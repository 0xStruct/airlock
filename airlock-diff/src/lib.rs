//! Differential randomized testing harness comparing `airlock-oracle` (Lean 4)
//! against `airlock-core` (Rust).

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use airlock_core::eval::eval_trace;
use airlock_core::lattice::{Conf, Integ, SecurityLabel};
use airlock_core::types::{
    Action, ActionKind, ApprovalScope, ApprovalToken, Effect, OracleTraceRequest, Policy,
    PolicyCond, Principal, Resource, ResourceKind, ResultMeta, SessionState, ToolCall, TraceResult,
    TraceStep,
};
use proptest::prelude::*;

/// Persistent handle to the compiled Lean 4 `airlock-oracle` binary.
pub struct OracleProcess {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl OracleProcess {
    pub fn spawn() -> Result<Self, String> {
        let bin = oracle_binary_path();
        if !bin.exists() {
            return Err(format!(
                "airlock-oracle binary not found at {}; run `make check-lean` first",
                bin.display()
            ));
        }
        let mut child = Command::new(&bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "missing oracle stdin".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "missing oracle stdout".to_owned())?;

        Ok(Self {
            child,
            stdin: BufWriter::new(stdin),
            stdout: BufReader::new(stdout),
        })
    }

    pub fn eval_trace(&mut self, req: &OracleTraceRequest) -> Result<TraceResult, String> {
        let mut line = serde_json::to_string(req).map_err(|e| format!("serialize error: {e}"))?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .map_err(|e| format!("oracle write error: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("oracle flush error: {e}"))?;

        let mut resp_line = String::new();
        let n = self
            .stdout
            .read_line(&mut resp_line)
            .map_err(|e| format!("oracle read error: {e}"))?;
        if n == 0 {
            return Err("airlock-oracle closed stdout unexpectedly".to_owned());
        }
        serde_json::from_str::<TraceResult>(resp_line.trim())
            .map_err(|e| format!("oracle JSON decode error: {e} (line: {resp_line})"))
    }
}

impl Drop for OracleProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn oracle_binary_path() -> PathBuf {
    if let Ok(p) = std::env::var("AIRLOCK_ORACLE_BIN") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../airlock-spec/.lake/build/bin/airlock-oracle")
}

pub fn arb_conf() -> impl Strategy<Value = Conf> {
    prop_oneof![Just(Conf::Public), Just(Conf::Internal), Just(Conf::Secret)]
}

pub fn arb_integ() -> impl Strategy<Value = Integ> {
    prop_oneof![
        Just(Integ::Untrusted),
        Just(Integ::Verified),
        Just(Integ::Trusted)
    ]
}

pub fn arb_label() -> impl Strategy<Value = SecurityLabel> {
    (arb_conf(), arb_integ()).prop_map(|(conf, integ)| SecurityLabel { conf, integ })
}

pub fn arb_action_kind() -> impl Strategy<Value = ActionKind> {
    prop_oneof![
        Just(ActionKind::FsRead),
        Just(ActionKind::FsWrite),
        Just(ActionKind::NetRequest),
        Just(ActionKind::ShellExec),
        Just(ActionKind::McpCall),
        Just(ActionKind::SubagentSpawn),
        Just(ActionKind::Declassify),
        Just(ActionKind::Endorse),
    ]
}

pub fn arb_resource_kind() -> impl Strategy<Value = ResourceKind> {
    prop_oneof![
        Just(ResourceKind::FilePath),
        Just(ResourceKind::Host),
        Just(ResourceKind::McpTool),
        Just(ResourceKind::Repo),
        Just(ResourceKind::Command),
    ]
}

pub fn arb_resource_id() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("/workspace/src/main.rs".to_owned()),
        Just("/workspace/.env".to_owned()),
        Just("/etc/passwd".to_owned()),
        Just("api.github.com".to_owned()),
        Just("attacker.example".to_owned()),
        Just("mcp://filesystem/read_file".to_owned()),
    ]
}

pub fn arb_cond() -> impl Strategy<Value = PolicyCond> {
    let leaf = prop_oneof![
        Just(PolicyCond::Always),
        arb_conf().prop_map(|conf| PolicyCond::SessionConfAtLeast { conf }),
        arb_integ().prop_map(|integ| PolicyCond::SessionIntegAtMost { integ }),
        prop_oneof![
            Just("/workspace".to_owned()),
            Just("/etc".to_owned()),
            Just("api.".to_owned()),
        ]
        .prop_map(|prefix| PolicyCond::ResourcePrefix { prefix }),
    ];
    leaf.prop_recursive(3, 16, 2, |inner| {
        prop_oneof![
            (inner.clone(), inner.clone()).prop_map(|(l, r)| PolicyCond::And {
                lhs: Box::new(l),
                rhs: Box::new(r),
            }),
            (inner.clone(), inner.clone()).prop_map(|(l, r)| PolicyCond::Or {
                lhs: Box::new(l),
                rhs: Box::new(r),
            }),
            inner.prop_map(|i| PolicyCond::Not { inner: Box::new(i) }),
        ]
    })
}

pub fn arb_policy(idx: usize) -> impl Strategy<Value = Policy> {
    (
        prop_oneof![
            Just(Effect::Permit),
            Just(Effect::Forbid),
            Just(Effect::RequireApproval)
        ],
        prop::collection::vec(arb_action_kind(), 1..=4),
        prop::collection::vec(arb_resource_kind(), 1..=3),
        arb_cond(),
    )
        .prop_map(move |(effect, action_kinds, resource_kinds, cond)| Policy {
            id: format!("pol-{idx}"),
            effect,
            action_kinds,
            resource_kinds,
            cond,
        })
}

pub fn arb_hash() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("h1".to_owned()),
        Just("h2".to_owned()),
        Just("h3".to_owned()),
        Just("other".to_owned()),
    ]
}

pub fn arb_nonce() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("n1".to_owned()),
        Just("n2".to_owned()),
        Just("n3".to_owned()),
    ]
}

pub fn arb_approval_token() -> impl Strategy<Value = ApprovalToken> {
    (
        arb_nonce(),
        arb_hash(),
        prop_oneof![
            Just(ApprovalScope::Declassify),
            Just(ApprovalScope::Endorse),
            Just(ApprovalScope::Both),
        ],
        arb_label(),
    )
        .prop_map(|(nonce, action_hash, scope, target_label)| ApprovalToken {
            nonce,
            action_hash,
            scope,
            target_label,
        })
}

pub fn arb_session_state() -> impl Strategy<Value = SessionState> {
    (
        0u64..=4,
        0u64..=4,
        prop::collection::vec(arb_action_kind(), 0..=6),
        arb_label(),
        prop::collection::vec(arb_approval_token(), 0..=3),
        prop::collection::vec(arb_nonce(), 0..=2),
    )
        .prop_map(
            |(depth, max_depth, caps, label, approvals, used_nonces)| SessionState {
                principal: Principal {
                    id: "agent".to_owned(),
                    origin_user: "alice".to_owned(),
                    depth,
                    max_depth,
                    caps,
                },
                label,
                approvals,
                used_nonces,
            },
        )
}

pub fn arb_step() -> impl Strategy<Value = TraceStep> {
    (
        arb_action_kind(),
        arb_resource_kind(),
        arb_resource_id(),
        arb_label(),
        arb_hash(),
        any::<bool>(),
        any::<bool>(),
        prop::option::of(arb_nonce()),
        arb_label(),
        any::<bool>(),
    )
        .prop_map(
            |(
                ak,
                rk,
                rid,
                rlabel,
                action_hash,
                is_sink,
                is_source,
                approval_nonce,
                res_label,
                contains_secret,
            )| TraceStep {
                call: ToolCall {
                    action: Action {
                        kind: ak,
                        name: format!("{ak:?}"),
                    },
                    resource: Resource {
                        kind: rk,
                        id: rid,
                        label: rlabel,
                    },
                    action_hash,
                    is_sink,
                    is_source,
                    approval_nonce,
                },
                result: ResultMeta {
                    label: res_label,
                    contains_secret,
                },
            },
        )
}

pub fn arb_trace_request() -> impl Strategy<Value = OracleTraceRequest> {
    let policies_strat = (0..=5usize).prop_flat_map(|n| (0..n).map(arb_policy).collect::<Vec<_>>());
    (
        arb_session_state(),
        policies_strat,
        prop::collection::vec(arb_step(), 0..=8),
    )
        .prop_map(|(state, policies, steps)| OracleTraceRequest {
            state,
            policies,
            steps,
        })
}

/// Runs `cases` randomized traces against both `airlock-core` and `airlock-oracle`.
pub fn run_differential_campaign(cases: u32) -> Result<(), String> {
    let oracle = std::cell::RefCell::new(OracleProcess::spawn()?);
    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases,
        max_shrink_iters: 500,
        ..proptest::test_runner::Config::default()
    });

    let strat = arb_trace_request();
    runner
        .run(&strat, |req| {
            let lean_res = oracle
                .borrow_mut()
                .eval_trace(&req)
                .map_err(|e| TestCaseError::fail(format!("oracle failed: {e}")))?;
            let rust_res = eval_trace(&req.state, &req.policies, &req.steps);
            prop_assert_eq!(rust_res, lean_res);
            Ok(())
        })
        .map_err(|e| format!("differential mismatch: {e}"))
}

#[cfg(test)]
mod tests {
    use super::run_differential_campaign;

    #[test]
    fn differential_rust_matches_lean_oracle() {
        let cases: u32 = std::env::var("AIRLOCK_DIFF_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(500);
        run_differential_campaign(cases).expect("differential campaign must pass");
    }
}
