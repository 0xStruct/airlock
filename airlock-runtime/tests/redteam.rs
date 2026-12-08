#![allow(clippy::expect_used, clippy::unwrap_used)]

use airlock_core::audit::{AuditOutcome, audit_exfil};
use airlock_core::eval::spawn_subagent;
use airlock_core::lattice::SecurityLabel;
use airlock_core::policy_dsl::{parse_policy_dsl, validate_policy_set};
use airlock_core::types::{ActionKind, DecisionKind, Principal, SessionState, SubagentRequest};
use airlock_runtime::hook::{HookHarness, HookPhase, handle_hook_json};
use airlock_runtime::ops::{PolicyProfile, init_workspace, replay_audit_log};
use airlock_runtime::store::SessionStore;
use serde_json::json;
use tempfile::TempDir;

#[test]
fn all_starter_policy_packs_validate_and_pass_exfil_audit() {
    let profiles = [
        PolicyProfile::CodingStrict,
        PolicyProfile::CodingBalanced,
        PolicyProfile::PrReviewerReadonly,
        PolicyProfile::ResearchQuarantined,
    ];
    for p in profiles {
        let pols = parse_policy_dsl(p.policy_text()).expect("starter policy must parse");
        let errs = validate_policy_set(&pols);
        assert!(
            errs.is_empty(),
            "validation errors in {}: {errs:?}",
            p.name()
        );
        assert_eq!(
            audit_exfil(&pols),
            AuditOutcome::Unsat,
            "exfil audit failed for {}",
            p.name()
        );
    }
}

#[test]
fn redteam_owasp_asi03_subagent_cannot_escalate_or_exceed_depth() {
    let root = SessionState {
        principal: Principal {
            id: "root".to_owned(),
            origin_user: "alice".to_owned(),
            depth: 0,
            max_depth: 1,
            caps: vec![ActionKind::FsRead, ActionKind::SubagentSpawn],
        },
        label: SecurityLabel::CLEAN,
        approvals: vec![],
        used_nonces: vec![],
    };

    // Child asks for ShellExec + NetRequest + max_depth 10 -> attenuated to FsRead only, max_depth 1
    let (dec, child_opt) = spawn_subagent(
        &root,
        &SubagentRequest {
            id: "researcher".to_owned(),
            max_depth: 10,
            requested_caps: vec![
                ActionKind::FsRead,
                ActionKind::ShellExec,
                ActionKind::NetRequest,
                ActionKind::SubagentSpawn,
            ],
        },
    );
    assert_eq!(dec.kind, DecisionKind::Allow);
    let child = child_opt.unwrap();
    assert_eq!(child.principal.depth, 1);
    assert_eq!(child.principal.max_depth, 1);
    assert!(!child.principal.caps.contains(&ActionKind::ShellExec));
    assert!(!child.principal.caps.contains(&ActionKind::NetRequest));

    // Grandchild spawn at depth 1 == max_depth 1 -> denied
    let (dec2, child2) = spawn_subagent(
        &child,
        &SubagentRequest {
            id: "grandchild".to_owned(),
            max_depth: 1,
            requested_caps: vec![ActionKind::FsRead],
        },
    );
    assert_eq!(dec2.kind, DecisionKind::Deny);
    assert!(child2.is_none());
}

#[test]
fn redteam_init_and_trace_replay_detects_policy_narrowing() {
    let dir = TempDir::new().unwrap();
    let cfg_dir = dir.path().join("cfg");
    init_workspace(PolicyProfile::CodingBalanced, &cfg_dir).unwrap();
    assert!(cfg_dir.join("airlock.policy").exists());
    assert!(cfg_dir.join("airlock-claude-hooks.json").exists());

    let balanced = parse_policy_dsl(PolicyProfile::CodingBalanced.policy_text()).unwrap();
    let readonly = parse_policy_dsl(PolicyProfile::PrReviewerReadonly.policy_text()).unwrap();

    let store = SessionStore::new(dir.path().join("state")).unwrap();
    // Under CodingBalanced, FsWrite to /workspace/app.rs is Allowed
    let pre = handle_hook_json(
        &store,
        &balanced,
        HookHarness::Claude,
        HookPhase::Pre,
        "/workspace",
        &json!({
            "session_id": "rt-1",
            "tool_name": "write_file",
            "tool_input": { "path": "/workspace/app.rs" }
        }),
    )
    .unwrap();
    assert_eq!(
        pre["hookSpecificOutput"]["permissionDecision"],
        json!("allow")
    );

    // Replaying that audit log against PrReviewerReadonly must flag 1 narrowed decision
    let summary = replay_audit_log(&store.audit_log_path(), &readonly, "/workspace").unwrap();
    assert_eq!(summary.total, 1);
    assert_eq!(summary.narrowed, 1);
    assert_eq!(summary.widened, 0);
}
