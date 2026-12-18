use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use airlock_core::canon::detect_secrets;
use airlock_core::eval::{find_matching_approval, pre_eval};
use airlock_core::lattice::SecurityLabel;
use airlock_core::types::{
    ActionKind, ApprovalScope, ApprovalToken, Decision, DecisionKind, DenyViolation, PendingOp,
    Policy, Principal, ResourceKind, SessionState, ToolCall,
};
use serde::{Deserialize, Serialize};

/// Persistent per-session state & append-only JSONL audit log.
pub struct SessionStore {
    root: PathBuf,
}

#[derive(Serialize)]
struct AuditEvent<'a> {
    version: u8,
    session_id: &'a str,
    phase: &'a str,
    tool_name: &'a str,
    resource_id: &'a str,
    action_hash: &'a str,
    decision: &'a Decision,
    label: SecurityLabel,
    replay: Option<ReplayInput>,
}

pub(crate) const AUDIT_VERSION: u8 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ReplayInput {
    pub state: SessionState,
    pub call: ToolCall,
}

impl ReplayInput {
    fn from_decision(state: &SessionState, call: &ToolCall) -> Self {
        let mut replay_call = call.clone();
        replay_call.approval_nonce = call
            .approval_nonce
            .as_ref()
            .map(|_| "audit-nonce".to_owned());
        let approvals = find_matching_approval(state, call)
            .map(|token| ApprovalToken {
                nonce: "audit-nonce".to_owned(),
                action_hash: call.action_hash.clone(),
                scope: token.scope,
                target_label: token.target_label,
            })
            .into_iter()
            .collect();
        let replay_state = SessionState {
            principal: Principal {
                id: "audit-principal".to_owned(),
                origin_user: "audit".to_owned(),
                depth: state.principal.depth,
                max_depth: state.principal.max_depth,
                caps: state.principal.caps.clone(),
            },
            label: state.label,
            approvals,
            used_nonces: Vec::new(),
        };
        Self {
            state: replay_state,
            call: replay_call,
        }
    }
}

pub(crate) fn approval_hint(session: &str, hash: &str, decision: &Decision) -> Option<String> {
    let scope = match (decision.kind, decision.violation) {
        (DecisionKind::RequireApproval, _) => "endorse",
        (_, Some(DenyViolation::ConfidentialityExfiltration)) => "declassify",
        (_, Some(DenyViolation::IntegrityViolation)) => "endorse",
        _ => return None,
    };
    let session = session.replace('\'', "'\"'\"'");
    Some(format!(
        "After reviewing the exact operation, an operator can run airlock approve --session '{session}' --action-hash {hash} --scope {scope}, then retry the same operation."
    ))
}

/// A schema-valid retry may use an operator approval without adding a tool argument.
pub(crate) fn evaluate_operation(
    state: &SessionState,
    policies: &[Policy],
    call: &mut ToolCall,
) -> (Decision, Option<PendingOp>) {
    let initial = pre_eval(state, policies, call);
    if call.approval_nonce.is_some()
        || !matches!(
            (initial.0.kind, initial.0.violation),
            (DecisionKind::RequireApproval, _)
                | (
                    _,
                    Some(
                        DenyViolation::ConfidentialityExfiltration
                            | DenyViolation::IntegrityViolation
                    )
                )
        )
    {
        return initial;
    }
    for approval in state
        .approvals
        .iter()
        .filter(|token| token.action_hash == call.action_hash)
    {
        call.approval_nonce = Some(approval.nonce.clone());
        let candidate = pre_eval(state, policies, call);
        if candidate.1.is_some() {
            return candidate;
        }
    }
    call.approval_nonce = None;
    initial
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionData {
    #[serde(flatten)]
    state: SessionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_hook: Option<HookReservation>,
    #[serde(default)]
    transcript_quarantined: bool,
    #[serde(default)]
    claude_fresh_history_admitted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct HookReservation {
    pub tool_use_id: String,
    pub action_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_context: Option<HookResultContext>,
    #[serde(default)]
    pub awaiting_redaction: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HookResultContext {
    pub request_hash: String,
    pub resource_label: SecurityLabel,
    pub is_source: bool,
}

pub(crate) struct LockedSession {
    path: PathBuf,
    data: SessionData,
    _lock: File,
}

impl LockedSession {
    pub(crate) fn state(&self) -> &SessionState {
        &self.data.state
    }

    pub(crate) fn pending_hook(&self) -> Option<&HookReservation> {
        self.data.pending_hook.as_ref()
    }

    pub(crate) fn transcript_quarantined(&self) -> bool {
        self.data.transcript_quarantined
    }

    pub(crate) fn claude_fresh_history_admitted(&self) -> bool {
        self.data.claude_fresh_history_admitted
    }

    pub(crate) fn admit_fresh_claude_history(&mut self) -> Result<(), String> {
        // Older startup clearances could have admitted unverified forks.
        self.data.claude_fresh_history_admitted = true;
        self.save()
    }

    pub(crate) fn quarantine_transcript(&mut self, state: SessionState) -> Result<(), String> {
        self.data.transcript_quarantined = true;
        self.complete(state)
    }

    pub(crate) fn await_redaction_verification(
        &mut self,
        state: SessionState,
    ) -> Result<(), String> {
        let reservation = self
            .data
            .pending_hook
            .as_mut()
            .ok_or("cannot await redaction verification without a hook reservation")?;
        reservation.awaiting_redaction = true;
        self.data.state = state;
        self.save()
    }

    /// Persist consumption before an authorized operation can be dispatched.
    pub(crate) fn reserve(
        &mut self,
        pending: &PendingOp,
        hook: Option<HookReservation>,
    ) -> Result<(), String> {
        if self.pending_hook().is_some() {
            return Err("session already has an in-flight hook operation".to_owned());
        }
        if let Some(nonce) = &pending.consumed_nonce {
            self.data.state.approvals.retain(|tok| tok.nonce != *nonce);
            self.data.state.used_nonces.push(nonce.clone());
        }
        let persist = hook.is_some() || pending.consumed_nonce.is_some();
        self.data.pending_hook = hook;
        if persist {
            self.save()?;
        }
        Ok(())
    }

    pub(crate) fn complete(&mut self, state: SessionState) -> Result<(), String> {
        self.data.state = state;
        self.clear_hook()
    }

    pub(crate) fn clear_hook(&mut self) -> Result<(), String> {
        self.data.pending_hook = None;
        self.save()
    }

    fn save(&self) -> Result<(), String> {
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.data)
            .map_err(|e| format!("failed to serialize session: {e}"))?;
        let mut file = private_file(&tmp, true, false)?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("failed to persist session: {e}"))?;
        fs::rename(&tmp, &self.path).map_err(|e| format!("failed to commit session: {e}"))?;
        #[cfg(unix)]
        if let Some(parent) = self.path.parent() {
            File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| format!("failed to sync session directory: {e}"))?;
        }
        Ok(())
    }
}

fn private_file(path: &Path, truncate: bool, append: bool) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options
        .create(true)
        .write(true)
        .truncate(truncate)
        .append(append);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))
}

impl SessionStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        fs::create_dir_all(root.join("sessions"))
            .map_err(|e| format!("failed to create session dir: {e}"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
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
        Ok(self
            .lock_session(session_id, origin_user, default_caps)?
            .data
            .state)
    }

    pub(crate) fn lock_session(
        &self,
        session_id: &str,
        origin_user: &str,
        default_caps: Vec<ActionKind>,
    ) -> Result<LockedSession, String> {
        if session_id.is_empty() {
            return Err("session ID is required".to_owned());
        }
        let path = self.session_path(session_id);
        let lock = private_file(&path.with_extension("lock"), false, false)?;
        lock.lock()
            .map_err(|e| format!("failed to lock session: {e}"))?;
        let data = match fs::read(&path) {
            Ok(bytes) => {
                let data: SessionData = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("failed to parse session state: {e}"))?;
                if data.state.principal.id != session_id {
                    return Err("session ID conflicts with existing session".to_owned());
                }
                return Ok(LockedSession {
                    path,
                    data,
                    _lock: lock,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => SessionData {
                state: SessionState {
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
                },
                pending_hook: None,
                transcript_quarantined: false,
                claude_fresh_history_admitted: false,
            },
            Err(e) => return Err(format!("failed to read session: {e}")),
        };
        let session = LockedSession {
            path,
            data,
            _lock: lock,
        };
        session.save()?;
        Ok(session)
    }

    pub fn mint_approval(
        &self,
        session_id: &str,
        action_hash: &str,
        scope: ApprovalScope,
        target_label: SecurityLabel,
    ) -> Result<ApprovalToken, String> {
        if action_hash.len() != 64 || !action_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("approval requires a SHA-256 operation hash".to_owned());
        }
        let mut session = self.lock_session(session_id, "local-user", all_default_caps())?;
        let state = &mut session.data.state;
        let nonce = format!(
            "tok-{}-{}",
            state.approvals.len() + state.used_nonces.len() + 1,
            &action_hash[..8]
        );
        let token = ApprovalToken {
            nonce,
            action_hash: action_hash.to_owned(),
            scope,
            target_label,
        };
        state.approvals.push(token.clone());
        session.save()?;
        Ok(token)
    }

    pub(crate) fn append_decision(
        &self,
        session_id: &str,
        phase: &str,
        state: &SessionState,
        call: &ToolCall,
        decision: &Decision,
        runtime_denial: bool,
    ) -> Result<(), String> {
        let sensitive = call.resource.kind == ResourceKind::Command
            || detect_secrets(&call.resource.id)
            || detect_secrets(&call.action.name);
        let event = AuditEvent {
            version: AUDIT_VERSION,
            session_id,
            phase,
            tool_name: if sensitive {
                "[withheld]"
            } else {
                &call.action.name
            },
            resource_id: if sensitive {
                "[withheld]"
            } else {
                &call.resource.id
            },
            action_hash: &call.action_hash,
            decision,
            label: state.label,
            replay: (!sensitive && !runtime_denial)
                .then(|| ReplayInput::from_decision(state, call)),
        };
        let path: PathBuf = self.root.join("audit.jsonl");
        let mut file = private_file(&path, false, true)?;
        file.lock()
            .map_err(|e| format!("failed to lock audit log: {e}"))?;
        let line =
            serde_json::to_string(&event).map_err(|e| format!("failed to encode audit: {e}"))?;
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
