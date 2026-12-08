use std::fs;
use std::path::Path;

use airlock_core::eval::pre_eval;
use airlock_core::lattice::SecurityLabel;
use airlock_core::types::{DecisionKind, PolicySet, Principal, SessionState};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::classifier::classify_tool_call;
use crate::store::all_default_caps;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyProfile {
    CodingStrict,
    CodingBalanced,
    PrReviewerReadonly,
    ResearchQuarantined,
}

impl PolicyProfile {
    pub fn policy_text(self) -> &'static str {
        match self {
            Self::CodingStrict => include_str!("../../policies/coding-strict.policy"),
            Self::CodingBalanced => include_str!("../../policies/coding-balanced.policy"),
            Self::PrReviewerReadonly => include_str!("../../policies/pr-reviewer-readonly.policy"),
            Self::ResearchQuarantined => include_str!("../../policies/research-quarantined.policy"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::CodingStrict => "coding-strict",
            Self::CodingBalanced => "coding-balanced",
            Self::PrReviewerReadonly => "pr-reviewer-readonly",
            Self::ResearchQuarantined => "research-quarantined",
        }
    }
}

pub fn init_workspace(profile: PolicyProfile, out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    let policy_path = out_dir.join("airlock.policy");
    fs::write(&policy_path, profile.policy_text())
        .map_err(|e| format!("failed to write {}: {e}", policy_path.display()))?;

    let claude_hooks = json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": ".*",
                "hooks": [{
                    "type": "command",
                    "command": format!("airlock hook --harness claude --phase pre --policy {}", policy_path.display())
                }]
            }],
            "PostToolUse": [{
                "matcher": ".*",
                "hooks": [{
                    "type": "command",
                    "command": format!("airlock hook --harness claude --phase post --policy {}", policy_path.display())
                }]
            }]
        }
    });
    let hooks_path = out_dir.join("airlock-claude-hooks.json");
    let hooks_str = serde_json::to_string_pretty(&claude_hooks)
        .map_err(|e| format!("JSON encode error: {e}"))?;
    fs::write(&hooks_path, hooks_str)
        .map_err(|e| format!("failed to write {}: {e}", hooks_path.display()))?;

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub total: usize,
    pub unchanged: usize,
    pub narrowed: usize,
    pub widened: usize,
}

#[derive(Deserialize)]
struct AuditRecord {
    session_id: String,
    tool_name: String,
    resource_id: String,
    decision: AuditDecision,
    label: SecurityLabel,
}

#[derive(Deserialize)]
struct AuditDecision {
    kind: DecisionKind,
}

/// Replays recorded `audit.jsonl` events against `policies` and summarizes decision shifts.
pub fn replay_audit_log(
    audit_path: &Path,
    policies: &PolicySet,
    workspace: &str,
) -> Result<ReplaySummary, String> {
    let raw = fs::read_to_string(audit_path)
        .map_err(|e| format!("failed to read {}: {e}", audit_path.display()))?;
    let mut summary = ReplaySummary {
        total: 0,
        unchanged: 0,
        narrowed: 0,
        widened: 0,
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: AuditRecord =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid audit JSONL line: {e}"))?;
        let args = json!({
            "path": rec.resource_id,
            "url": rec.resource_id,
            "command": rec.resource_id,
        });
        let call = classify_tool_call(&rec.tool_name, &args, workspace);
        let state = SessionState {
            principal: Principal {
                id: rec.session_id,
                origin_user: "replay".to_owned(),
                depth: 0,
                max_depth: 3,
                caps: all_default_caps(),
            },
            label: rec.label,
            approvals: Vec::new(),
            used_nonces: Vec::new(),
        };
        let (new_dec, _) = pre_eval(&state, policies, &call);
        summary.total += 1;
        match (rec.decision.kind, new_dec.kind) {
            (a, b) if a == b => summary.unchanged += 1,
            (DecisionKind::Allow, _) => summary.narrowed += 1,
            (_, DecisionKind::Allow) => summary.widened += 1,
            _ => summary.unchanged += 1,
        }
    }
    Ok(summary)
}
