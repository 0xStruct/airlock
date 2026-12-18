use std::fs;
use std::path::Path;

use airlock_core::eval::pre_eval;
use airlock_core::types::{DecisionKind, Policy};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::store::{AUDIT_VERSION, ReplayInput, SessionStore};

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
    init_workspace_with_state(profile, out_dir, &SessionStore::default_root())
}

pub fn init_workspace_with_state(
    profile: PolicyProfile,
    out_dir: &Path,
    state_dir: &Path,
) -> Result<(), String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    let workspace = fs::canonicalize(out_dir)
        .map_err(|e| format!("failed to resolve {}: {e}", out_dir.display()))?;
    let state_dir = std::path::absolute(state_dir)
        .map_err(|e| format!("failed to resolve state directory: {e}"))?;
    let root = workspace.to_str().ok_or("workspace path must be UTF-8")?;
    if root == "/" || root.contains(['"', ';', '\n', '\r']) {
        return Err("workspace path cannot be represented in the starter policy".to_owned());
    }
    let policy_path = workspace.join("airlock.policy");
    let profile = profile
        .policy_text()
        .replace("\"/workspace\"", &format!("\"{root}/\""))
        .replace("\"/workspace/", &format!("\"{root}/"));
    fs::write(&policy_path, profile)
        .map_err(|e| format!("failed to write {}: {e}", policy_path.display()))?;
    let executable = std::env::current_exe()
        .map_err(|e| format!("failed to find the Airlock executable: {e}"))?;
    let hook = |phase| {
        json!({
            "type": "command",
            "command": executable,
            "args": ["--state-dir", &state_dir.to_string_lossy(), "hook", "--harness", "claude",
                "--phase", phase, "--policy", &policy_path.to_string_lossy(), "--workspace",
                &workspace.to_string_lossy()],
            "onFailure": "block"
        })
    };
    let claude_hooks = json!({
        "hooks": {
            "SessionStart": [{ "matcher": "startup|clear|fork", "hooks": [hook("guard")] }],
            "UserPromptSubmit": [{ "hooks": [hook("guard")] }],
            "PreCompact": [{ "hooks": [hook("guard")] }],
            "PreToolUse": [{ "hooks": [hook("pre")] }],
            "PreSkillShellCommand": [{ "hooks": [hook("pre")] }],
            "PostToolUse": [{ "hooks": [hook("post")] }],
            "PostToolUseFailure": [{ "hooks": [hook("failed")] }],
            "PermissionDenied": [{ "hooks": [hook("denied")] }],
            "PostToolBatch": [{ "hooks": [hook("batch")] }]
        }
    });
    let hooks_path = out_dir.join("airlock-claude-hooks.json");
    let hooks_str = serde_json::to_string_pretty(&claude_hooks)
        .map_err(|e| format!("JSON encode error: {e}"))?;
    fs::write(&hooks_path, hooks_str)
        .map_err(|e| format!("failed to write {}: {e}", hooks_path.display()))?;

    Ok(())
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub total: usize,
    pub unchanged: usize,
    pub narrowed: usize,
    pub widened: usize,
    pub unreplayable: usize,
}

#[derive(Deserialize)]
struct AuditRecord {
    #[serde(default)]
    version: u8,
    decision: AuditDecision,
    #[serde(default)]
    replay: Option<ReplayInput>,
}

#[derive(Deserialize)]
struct AuditDecision {
    kind: DecisionKind,
}

fn allowance(decision: DecisionKind) -> u8 {
    match decision {
        DecisionKind::Deny => 0,
        DecisionKind::RequireApproval => 1,
        DecisionKind::Allow => 2,
    }
}

/// Replays recorded decision inputs. Older or withheld records count as unreplayable.
pub fn replay_audit_log(
    audit_path: &Path,
    policies: &[Policy],
    _workspace: &str,
) -> Result<ReplaySummary, String> {
    use std::cmp::Ordering;
    use std::io::{BufRead, BufReader};

    let file = fs::File::open(audit_path)
        .map_err(|e| format!("failed to open {}: {e}", audit_path.display()))?;
    let mut summary = ReplaySummary::default();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| format!("failed to read audit line {}: {e}", index + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: AuditRecord = serde_json::from_str(&line)
            .map_err(|e| format!("invalid audit record at line {}: {e}", index + 1))?;
        summary.total += 1;
        if rec.version == AUDIT_VERSION
            && let Some(replay) = rec.replay
        {
            let (decision, _) = pre_eval(&replay.state, policies, &replay.call);
            match allowance(decision.kind).cmp(&allowance(rec.decision.kind)) {
                Ordering::Equal => summary.unchanged += 1,
                Ordering::Less => summary.narrowed += 1,
                Ordering::Greater => summary.widened += 1,
            }
        } else {
            summary.unreplayable += 1;
        }
    }
    Ok(summary)
}
