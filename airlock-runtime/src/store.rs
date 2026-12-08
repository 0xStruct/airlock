use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use airlock_core::lattice::SecurityLabel;
use airlock_core::types::{
    ActionKind, ApprovalScope, ApprovalToken, Decision, OutputAction, Principal, SessionState,
};
use serde::Serialize;

/// Persistent per-session state & append-only JSONL audit log.
pub struct SessionStore {
    root: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct AuditEvent<'a> {
    pub session_id: &'a str,
    pub phase: &'a str,
    pub tool_name: &'a str,
    pub resource_id: &'a str,
    pub action_hash: &'a str,
    pub decision: &'a Decision,
    pub output_action: OutputAction,
    pub label: SecurityLabel,
}

impl SessionStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        fs::create_dir_all(root.join("sessions"))
            .map_err(|e| format!("failed to create session dir: {e}"))?;
        Ok(Self { root })
    }

    pub fn default_root() -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".airlock")
    }

    fn session_path(&self, session_id: &str) -> PathBuf {
        let safe_id: String = session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.root.join("sessions").join(format!("{safe_id}.json"))
    }

    pub fn load_or_init(
        &self,
        session_id: &str,
        origin_user: &str,
        default_caps: Vec<ActionKind>,
    ) -> Result<SessionState, String> {
        let path = self.session_path(session_id);
        if path.exists() {
            let data =
                fs::read_to_string(&path).map_err(|e| format!("failed to read session: {e}"))?;
            return serde_json::from_str(&data)
                .map_err(|e| format!("failed to parse session state: {e}"));
        }
        let state = SessionState {
            principal: Principal {
                id: session_id.to_owned(),
                origin_user: origin_user.to_owned(),
                depth: 0,
                max_depth: 3,
                caps: default_caps,
            },
            label: SecurityLabel::CLEAN,
            approvals: Vec::new(),
            used_nonces: Vec::new(),
        };
        self.save(session_id, &state)?;
        Ok(state)
    }

    pub fn save(&self, session_id: &str, state: &SessionState) -> Result<(), String> {
        let path = self.session_path(session_id);
        let tmp = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(state)
            .map_err(|e| format!("failed to serialize session: {e}"))?;
        fs::write(&tmp, json).map_err(|e| format!("failed to write tmp session: {e}"))?;
        fs::rename(&tmp, &path).map_err(|e| format!("failed to commit session: {e}"))?;
        Ok(())
    }

    pub fn mint_approval(
        &self,
        session_id: &str,
        action_hash: &str,
        scope: ApprovalScope,
        target_label: SecurityLabel,
    ) -> Result<ApprovalToken, String> {
        let mut state = self.load_or_init(session_id, "local-user", all_default_caps())?;
        let nonce = format!(
            "tok-{}-{}",
            state.approvals.len() + state.used_nonces.len() + 1,
            &action_hash[..action_hash.len().min(8)]
        );
        let token = ApprovalToken {
            nonce,
            action_hash: action_hash.to_owned(),
            scope,
            target_label,
        };
        state.approvals.push(token.clone());
        self.save(session_id, &state)?;
        Ok(token)
    }

    pub fn append_audit(&self, event: &AuditEvent<'_>) -> Result<(), String> {
        let path: PathBuf = self.root.join("audit.jsonl");
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("failed to open audit log {}: {e}", path.display()))?;
        let line =
            serde_json::to_string(event).map_err(|e| format!("failed to encode audit: {e}"))?;
        writeln!(file, "{line}").map_err(|e| format!("failed to write audit log: {e}"))?;
        Ok(())
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.root.join("audit.jsonl")
    }
}

pub fn all_default_caps() -> Vec<ActionKind> {
    vec![
        ActionKind::FsRead,
        ActionKind::FsWrite,
        ActionKind::NetRequest,
        ActionKind::ShellExec,
        ActionKind::McpCall,
        ActionKind::SubagentSpawn,
        ActionKind::Declassify,
        ActionKind::Endorse,
    ]
}

pub fn load_policies_from_path(path: &Path) -> Result<airlock_core::types::PolicySet, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read policy {}: {e}", path.display()))?;
    let policies = airlock_core::policy_dsl::parse_policy_dsl(&raw)?;
    let errs = airlock_core::policy_dsl::validate_policy_set(&policies);
    if !errs.is_empty() {
        return Err(format!("invalid policy set: {errs:?}"));
    }
    Ok(policies)
}
