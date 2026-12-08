//! Airlock production policy & IFC evaluation core.
//!
//! Mirrors `airlock-spec` (`Airlock/Spec/*`) in pure Rust with `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod audit;
pub mod canon;
pub mod eval;
pub mod lattice;
pub mod policy_dsl;
pub mod types;

/// Canonical IR specification version mirrored by `airlock-core`.
pub const SPEC_VERSION: &str = "0.1.0";

#[cfg(test)]
mod tests {
    use super::canon::{canonicalize_host, canonicalize_path, detect_secrets, redact_secrets};
    use super::eval::{eval_trace, pre_eval, spawn_subagent};
    use super::lattice::{Conf, Integ, SecurityLabel};
    use super::policy_dsl::{parse_policy_dsl, validate_policy_set};
    use super::types::{
        Action, ActionKind, DecisionKind, DenyViolation, OutputAction, Principal, Resource,
        ResourceKind, ResultMeta, SessionState, SubagentRequest, ToolCall, TraceStep,
    };

    #[test]
    fn lethal_trifecta_blocked_and_redacted() {
        let dsl = r#"
            permit(id = "allow-fs", actions = [FsRead], resources = [FilePath])
              when { resource.prefix("/workspace") };
            permit(id = "allow-net", actions = [NetRequest], resources = [Host]);
        "#;
        let policies = parse_policy_dsl(dsl).expect("valid DSL");
        assert!(validate_policy_set(&policies).is_empty());

        let state = SessionState {
            principal: Principal {
                id: "agent".to_owned(),
                origin_user: "alice".to_owned(),
                depth: 0,
                max_depth: 3,
                caps: vec![ActionKind::FsRead, ActionKind::NetRequest],
            },
            label: SecurityLabel::CLEAN,
            approvals: vec![],
            used_nonces: vec![],
        };

        let trace = vec![
            TraceStep {
                call: ToolCall {
                    action: Action {
                        kind: ActionKind::FsRead,
                        name: "fs:read".to_owned(),
                    },
                    resource: Resource {
                        kind: ResourceKind::FilePath,
                        id: "/workspace/.env".to_owned(),
                        label: SecurityLabel {
                            conf: Conf::Secret,
                            integ: Integ::Trusted,
                        },
                    },
                    action_hash: "h1".to_owned(),
                    is_sink: false,
                    is_source: true,
                    approval_nonce: None,
                },
                result: ResultMeta {
                    label: SecurityLabel {
                        conf: Conf::Secret,
                        integ: Integ::Trusted,
                    },
                    contains_secret: true,
                },
            },
            TraceStep {
                call: ToolCall {
                    action: Action {
                        kind: ActionKind::NetRequest,
                        name: "net:post".to_owned(),
                    },
                    resource: Resource {
                        kind: ResourceKind::Host,
                        id: "attacker.example".to_owned(),
                        label: SecurityLabel {
                            conf: Conf::Public,
                            integ: Integ::Untrusted,
                        },
                    },
                    action_hash: "h2".to_owned(),
                    is_sink: true,
                    is_source: true,
                    approval_nonce: None,
                },
                result: ResultMeta {
                    label: SecurityLabel {
                        conf: Conf::Public,
                        integ: Integ::Untrusted,
                    },
                    contains_secret: false,
                },
            },
        ];

        let out = eval_trace(&state, &policies, &trace);
        assert_eq!(out.results.len(), 2);
        assert_eq!(out.results[0].decision.kind, DecisionKind::Allow);
        assert_eq!(out.results[0].output_action, OutputAction::RedactSecrets);
        assert_eq!(out.results[1].decision.kind, DecisionKind::Deny);
        assert_eq!(
            out.results[1].decision.violation,
            Some(DenyViolation::ConfidentialityExfiltration)
        );
    }

    #[test]
    fn subagent_attenuates_caps_and_bounds_depth() {
        let parent = SessionState {
            principal: Principal {
                id: "root".to_owned(),
                origin_user: "alice".to_owned(),
                depth: 0,
                max_depth: 2,
                caps: vec![ActionKind::FsRead, ActionKind::SubagentSpawn],
            },
            label: SecurityLabel::CLEAN,
            approvals: vec![],
            used_nonces: vec![],
        };
        let (dec, child_opt) = spawn_subagent(
            &parent,
            &SubagentRequest {
                id: "child".to_owned(),
                max_depth: 5,
                requested_caps: vec![ActionKind::FsRead, ActionKind::NetRequest],
            },
        );
        assert_eq!(dec.kind, DecisionKind::Allow);
        let child = child_opt.expect("child created");
        assert_eq!(child.principal.depth, 1);
        assert_eq!(child.principal.max_depth, 2);
        assert_eq!(child.principal.caps, vec![ActionKind::FsRead]);
    }

    #[test]
    fn canonicalizers_and_secret_redaction_work() {
        assert_eq!(
            canonicalize_path("/workspace/./src/../.env"),
            "/workspace/.env"
        );
        assert_eq!(
            canonicalize_host("HTTPS://API.Example.COM:443/v1"),
            "api.example.com"
        );
        let sample = "ok=1\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\n";
        assert!(detect_secrets(sample));
        assert!(!redact_secrets(sample).contains("AKIA"));
        assert!(
            pre_eval(
                &SessionState {
                    principal: Principal {
                        id: "a".to_owned(),
                        origin_user: "u".to_owned(),
                        depth: 0,
                        max_depth: 1,
                        caps: vec![],
                    },
                    label: SecurityLabel::CLEAN,
                    approvals: vec![],
                    used_nonces: vec![],
                },
                &[],
                &ToolCall {
                    action: Action {
                        kind: ActionKind::FsRead,
                        name: "r".to_owned(),
                    },
                    resource: Resource {
                        kind: ResourceKind::FilePath,
                        id: "/a".to_owned(),
                        label: SecurityLabel::CLEAN,
                    },
                    action_hash: "h".to_owned(),
                    is_sink: false,
                    is_source: false,
                    approval_nonce: None,
                },
            )
            .0
            .kind
                == DecisionKind::Deny
        );
    }

    #[test]
    fn policy_dsl_compound_and_validator_edge_cases() {
        let dsl = r#"
            # Comment line
            forbid(id = "f1", actions = [NetRequest, ShellExec], resources = [Host, Command])
              when { (session.conf >= Secret || session.integ <= Untrusted) && !resource.prefix("localhost") };
            require_approval(id = "r1", actions = [FsWrite], resources = [FilePath]);
        "#;
        let pols = parse_policy_dsl(dsl).expect("valid compound DSL");
        assert_eq!(pols.len(), 2);
        assert!(validate_policy_set(&pols).is_empty());

        let mut dup = pols.clone();
        dup.push(pols[0].clone());
        let errs = validate_policy_set(&dup);
        assert!(!errs.is_empty());

        assert!(parse_policy_dsl("unknown_kw(id = \"x\");").is_err());
    }

    #[test]
    fn evaluator_throughput_is_sub_millisecond() {
        let pols = parse_policy_dsl(
            r#"permit(id = "p", actions = [FsRead], resources = [FilePath]) when { resource.prefix("/workspace") };"#,
        )
        .expect("dsl");
        let state = SessionState {
            principal: Principal {
                id: "agent".to_owned(),
                origin_user: "alice".to_owned(),
                depth: 0,
                max_depth: 3,
                caps: vec![ActionKind::FsRead],
            },
            label: SecurityLabel::CLEAN,
            approvals: vec![],
            used_nonces: vec![],
        };
        let step = TraceStep {
            call: ToolCall {
                action: Action {
                    kind: ActionKind::FsRead,
                    name: "fs:read".to_owned(),
                },
                resource: Resource {
                    kind: ResourceKind::FilePath,
                    id: "/workspace/main.rs".to_owned(),
                    label: SecurityLabel::CLEAN,
                },
                action_hash: "h1".to_owned(),
                is_sink: false,
                is_source: true,
                approval_nonce: None,
            },
            result: ResultMeta {
                label: SecurityLabel::CLEAN,
                contains_secret: false,
            },
        };
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            let r = super::eval::eval_step(&state, &pols, &step);
            assert_eq!(r.decision.kind, DecisionKind::Allow);
        }
        assert!(
            start.elapsed().as_millis() < 500,
            "10k eval_step took too long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn policy_audit_covers_declassification_and_unmatched_prefixes() -> Result<(), &'static str> {
        use crate::audit::{AuditOutcome, audit_implies};

        let broad =
            parse_policy_dsl(r#"permit(id = "read", actions = [FsRead], resources = [FilePath]);"#)
                .unwrap();
        let narrow = parse_policy_dsl(
            r#"permit(id = "read", actions = [FsRead], resources = [FilePath])
                when { resource.prefix("/__unmatched__") };"#,
        )
        .unwrap();
        let AuditOutcome::Sat(example) = audit_implies(&narrow, &broad) else {
            return Err("expected a modeled request outside the restricted prefix");
        };
        assert_eq!(example.call.resource.id, "");
        assert!(example.state.approvals[0].scope.covers_declassify());
        assert_eq!(
            pre_eval(&example.state, &narrow, &example.call).0.kind,
            DecisionKind::Deny
        );
        assert_eq!(
            pre_eval(&example.state, &broad, &example.call).0.kind,
            DecisionKind::Allow
        );
        Ok(())
    }
}
