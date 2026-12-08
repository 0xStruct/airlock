use serde::{Deserialize, Serialize};

use crate::eval::pre_eval;
use crate::lattice::{Conf, Integ, SecurityLabel};
use crate::types::{
    Action, ActionKind, ApprovalScope, ApprovalToken, DecisionKind, Policy, PolicyCond, Principal,
    Resource, ResourceKind, SessionState, ToolCall,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCounterexample {
    pub state: SessionState,
    pub call: ToolCall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditOutcome {
    Unsat,
    Sat(Box<AuditCounterexample>),
}

fn collect_prefixes_cond(cond: &PolicyCond, out: &mut Vec<String>) {
    match cond {
        PolicyCond::Always
        | PolicyCond::SessionConfAtLeast { .. }
        | PolicyCond::SessionIntegAtMost { .. } => {}
        PolicyCond::ResourcePrefix { prefix } => {
            if !out.contains(prefix) {
                out.push(prefix.clone());
            }
        }
        PolicyCond::And { lhs, rhs } | PolicyCond::Or { lhs, rhs } => {
            collect_prefixes_cond(lhs, out);
            collect_prefixes_cond(rhs, out);
        }
        PolicyCond::Not { inner } => collect_prefixes_cond(inner, out),
    }
}

fn collect_prefixes(policies: &[Policy]) -> Vec<String> {
    let mut out = Vec::new();
    for p in policies {
        collect_prefixes_cond(&p.cond, &mut out);
    }
    out
}

fn candidate_resource_ids(policies: &[Policy]) -> Vec<String> {
    let mut ids = collect_prefixes(policies);
    // Include an unmatched sentinel resource ID so `!resource.prefix(...)` branches are explored
    ids.push("/__unmatched__".to_owned());
    ids
}

const ALL_CONFS: [Conf; 3] = [Conf::Public, Conf::Internal, Conf::Secret];
const ALL_INTEGS: [Integ; 3] = [Integ::Untrusted, Integ::Verified, Integ::Trusted];
const ALL_ACTIONS: [ActionKind; 8] = [
    ActionKind::FsRead,
    ActionKind::FsWrite,
    ActionKind::NetRequest,
    ActionKind::ShellExec,
    ActionKind::McpCall,
    ActionKind::SubagentSpawn,
    ActionKind::Declassify,
    ActionKind::Endorse,
];
const ALL_RESOURCES: [ResourceKind; 5] = [
    ResourceKind::FilePath,
    ResourceKind::Host,
    ResourceKind::McpTool,
    ResourceKind::Repo,
    ResourceKind::Command,
];

struct ProbeSpec<'a> {
    s_conf: Conf,
    s_integ: Integ,
    r_conf: Conf,
    r_integ: Integ,
    act: ActionKind,
    rk: ResourceKind,
    res_id: &'a str,
    is_sink: bool,
    with_tok: bool,
    with_declassify: bool,
}

fn make_probe_pair(spec: ProbeSpec<'_>) -> (SessionState, ToolCall) {
    let mut approvals = Vec::new();
    let approval_nonce = if spec.with_tok {
        approvals.push(ApprovalToken {
            nonce: "audit-tok".to_owned(),
            action_hash: "audit-hash".to_owned(),
            scope: if spec.with_declassify {
                ApprovalScope::Both
            } else {
                ApprovalScope::Endorse
            },
            target_label: SecurityLabel {
                conf: Conf::Public,
                integ: Integ::Trusted,
            },
        });
        Some("audit-tok".to_owned())
    } else {
        None
    };

    let state = SessionState {
        principal: Principal {
            id: "audit-agent".to_owned(),
            origin_user: "audit".to_owned(),
            depth: 0,
            max_depth: 3,
            caps: ALL_ACTIONS.to_vec(),
        },
        label: SecurityLabel {
            conf: spec.s_conf,
            integ: spec.s_integ,
        },
        approvals,
        used_nonces: Vec::new(),
    };
    let call = ToolCall {
        action: Action {
            kind: spec.act,
            name: format!("{:?}", spec.act),
        },
        resource: Resource {
            kind: spec.rk,
            id: spec.res_id.to_owned(),
            label: SecurityLabel {
                conf: spec.r_conf,
                integ: spec.r_integ,
            },
        },
        action_hash: "audit-hash".to_owned(),
        is_sink: spec.is_sink,
        is_source: false,
        approval_nonce,
    };
    (state, call)
}

/// Checks whether any `Secret` session without declassification can write to a `Public` sink.
pub fn audit_exfil(policies: &[Policy]) -> AuditOutcome {
    let res_ids = candidate_resource_ids(policies);
    for &s_integ in &ALL_INTEGS {
        for &r_integ in &ALL_INTEGS {
            for &act in &ALL_ACTIONS {
                for &rk in &ALL_RESOURCES {
                    for res_id in &res_ids {
                        for &with_tok in &[false, true] {
                            let (state, call) = make_probe_pair(ProbeSpec {
                                s_conf: Conf::Secret,
                                s_integ,
                                r_conf: Conf::Public,
                                r_integ,
                                act,
                                rk,
                                res_id,
                                is_sink: true,
                                with_tok,
                                with_declassify: false,
                            });
                            if pre_eval(&state, policies, &call).0.kind == DecisionKind::Allow {
                                return AuditOutcome::Sat(Box::new(AuditCounterexample {
                                    state,
                                    call,
                                }));
                            }
                        }
                    }
                }
            }
        }
    }
    AuditOutcome::Unsat
}

/// Checks whether `new_pol` is strictly narrower than or equal to `old_pol` (`new_pol => old_pol`).
pub fn audit_implies(old_pol: &[Policy], new_pol: &[Policy]) -> AuditOutcome {
    let mut all_pol = Vec::with_capacity(old_pol.len() + new_pol.len());
    all_pol.extend_from_slice(old_pol);
    all_pol.extend_from_slice(new_pol);
    let res_ids = candidate_resource_ids(&all_pol);

    for &s_conf in &ALL_CONFS {
        for &s_integ in &ALL_INTEGS {
            for &r_conf in &ALL_CONFS {
                for &r_integ in &ALL_INTEGS {
                    for &act in &ALL_ACTIONS {
                        for &rk in &ALL_RESOURCES {
                            for res_id in &res_ids {
                                for &is_sink in &[false, true] {
                                    for &with_tok in &[false, true] {
                                        let (state, call) = make_probe_pair(ProbeSpec {
                                            s_conf,
                                            s_integ,
                                            r_conf,
                                            r_integ,
                                            act,
                                            rk,
                                            res_id,
                                            is_sink,
                                            with_tok,
                                            with_declassify: false,
                                        });
                                        let old_allow = pre_eval(&state, old_pol, &call).0.kind
                                            == DecisionKind::Allow;
                                        let new_allow = pre_eval(&state, new_pol, &call).0.kind
                                            == DecisionKind::Allow;
                                        if new_allow && !old_allow {
                                            return AuditOutcome::Sat(Box::new(
                                                AuditCounterexample { state, call },
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    AuditOutcome::Unsat
}

/// Checks whether `p1` and `p2` are mutually exclusive (cannot both allow the same call).
pub fn audit_disjoint(p1: &[Policy], p2: &[Policy]) -> AuditOutcome {
    let mut all_pol = Vec::with_capacity(p1.len() + p2.len());
    all_pol.extend_from_slice(p1);
    all_pol.extend_from_slice(p2);
    let res_ids = candidate_resource_ids(&all_pol);

    for &s_conf in &ALL_CONFS {
        for &s_integ in &ALL_INTEGS {
            for &r_conf in &ALL_CONFS {
                for &r_integ in &ALL_INTEGS {
                    for &act in &ALL_ACTIONS {
                        for &rk in &ALL_RESOURCES {
                            for res_id in &res_ids {
                                for &is_sink in &[false, true] {
                                    for &with_tok in &[false, true] {
                                        let (state, call) = make_probe_pair(ProbeSpec {
                                            s_conf,
                                            s_integ,
                                            r_conf,
                                            r_integ,
                                            act,
                                            rk,
                                            res_id,
                                            is_sink,
                                            with_tok,
                                            with_declassify: false,
                                        });
                                        let a1 = pre_eval(&state, p1, &call).0.kind
                                            == DecisionKind::Allow;
                                        let a2 = pre_eval(&state, p2, &call).0.kind
                                            == DecisionKind::Allow;
                                        if a1 && a2 {
                                            return AuditOutcome::Sat(Box::new(
                                                AuditCounterexample { state, call },
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    AuditOutcome::Unsat
}
