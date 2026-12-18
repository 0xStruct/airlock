use std::path::Path;

use airlock_core::canon::{detect_secrets, hash_operation, redact_secrets};
use airlock_core::eval::apply_result_taint;
use airlock_core::lattice::Conf;
use airlock_core::types::{
    ActionKind, Decision, DecisionKind, DenyViolation, OutputAction, PolicySet, SessionState,
    ToolCall,
};
use serde_json::{Value, json};

use crate::classifier::{classify_output, classify_tool_call};
use crate::store::{
    HookReservation, HookResultContext, SessionStore, all_default_caps, approval_hint,
    evaluate_operation,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookHarness {
    Claude,
    Codex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPhase {
    Pre,
    Post,
    Failed,
    Denied,
    Batch,
    Guard,
}

const QUARANTINE_REASON: &str = "Airlock quarantined this Claude session because its transcript may contain sensitive tool output. Start a fresh session.";
const PENDING_REASON: &str =
    "Airlock is waiting for the previous tool result or its redaction to be verified.";
const HISTORY_REASON: &str =
    "Airlock could not verify this Claude session's starting history. Start a fresh session.";
const COMPACTION_REASON: &str = "Airlock blocked compaction because Claude may restore sensitive file contents to the conversation.";

/// Apply decisions and result handling to a correlated harness tool use.
pub fn handle_hook_json(
    store: &SessionStore,
    policies: &PolicySet,
    harness: HookHarness,
    phase: HookPhase,
    workspace: &str,
    payload: &Value,
) -> Result<Value, String> {
    let session_id = required_str(payload, "session_id")?;
    let mut session = store.lock_session(session_id, "hook-user", all_default_caps())?;
    if phase == HookPhase::Guard {
        match (harness, payload["hook_event_name"].as_str()) {
            (HookHarness::Claude, Some("SessionStart")) => {
                // Claude omits the parent ID, so Airlock cannot verify or inherit its label.
                match payload["source"].as_str() {
                    Some("startup" | "clear") => session.admit_fresh_claude_history()?,
                    Some("fork") => session.quarantine_transcript(session.state().clone())?,
                    _ => {}
                }
                return Ok(json!({}));
            }
            (HookHarness::Claude, Some("UserPromptSubmit" | "PreCompact")) => {}
            _ => return Err("expected a Claude session guard hook payload".to_owned()),
        }
        let reason = if session.transcript_quarantined() {
            Some(QUARANTINE_REASON)
        } else if session.pending_hook().is_some() {
            Some(PENDING_REASON)
        } else if !session.claude_fresh_history_admitted() {
            Some(HISTORY_REASON)
        } else if payload["hook_event_name"] == "PreCompact"
            && session.state().label.conf == Conf::Secret
        {
            Some(COMPACTION_REASON)
        } else {
            None
        };
        return Ok(match reason {
            Some(reason) => json!({"decision": "block", "reason": reason}),
            None => json!({}),
        });
    }
    if session.transcript_quarantined() {
        return Err(QUARANTINE_REASON.to_owned());
    }
    let scope = json!([
        "hook",
        match harness {
            HookHarness::Claude => "claude",
            HookHarness::Codex => "codex",
        }
    ]);
    let cwd = Path::new(payload["cwd"].as_str().unwrap_or(workspace));

    if phase == HookPhase::Batch {
        require_claude_event(harness, payload, "PostToolBatch")?;
        let calls = payload["tool_calls"]
            .as_array()
            .ok_or("missing tool_calls")?;
        let exposed_secret = calls
            .iter()
            .filter_map(|tool| tool.get("tool_response"))
            .any(|result| detect_secrets(&result.to_string()));
        let completed = session
            .pending_hook()
            .and_then(|reservation| {
                let tool = calls
                    .iter()
                    .find(|tool| tool["tool_use_id"].as_str() == Some(&reservation.tool_use_id))?;
                Some((reservation, tool))
            })
            .map(|(reservation, tool)| {
                let context = HookRequest::parse(tool)?
                    .match_result(Some(reservation), workspace, cwd, &scope)?
                    .ok_or("batch result does not match the authorized operation")?;
                let result = tool
                    .get("tool_response")
                    .filter(|result| result.is_string() || result.is_array())
                    .ok_or("missing completed tool result")?;
                // A matched response can be a refusal or a tool result. Taint either way.
                Ok::<_, String>(evaluate_hook_result(session.state(), &context, result).1)
            })
            .transpose();
        if exposed_secret {
            // PostToolUse can complete before the host honors its output replacement.
            // Check the actual batch even if the reservation is gone or cannot be matched.
            let mut state = completed
                .ok()
                .flatten()
                .unwrap_or_else(|| session.state().clone());
            state.label.conf = Conf::Secret;
            session.quarantine_transcript(state)?;
            return Ok(json!({"decision": "block", "reason": QUARANTINE_REASON}));
        }
        if let Some(state) = completed? {
            session.complete(state)?;
        }
        return Ok(json!({}));
    }

    if phase == HookPhase::Denied {
        require_claude_event(harness, payload, "PermissionDenied")?;
        let tool_use_id = required_str(payload, "tool_use_id")?;
        if session.pending_hook().is_some_and(|reservation| {
            reservation.tool_use_id == tool_use_id && !reservation.awaiting_redaction
        }) {
            let denied = HookRequest::parse(payload)?;
            if denied
                .match_result(session.pending_hook(), workspace, cwd, &scope)?
                .is_some()
            {
                session.clear_hook()?;
            }
        }
        return Ok(json!({}));
    }

    let request = HookRequest::parse(payload)?;
    if phase == HookPhase::Pre {
        if session.pending_hook().is_some() {
            return Err(PENDING_REASON.to_owned());
        }
        let mut call = request.classify(workspace, cwd, &scope)?;
        let (mut decision, mut pending) = evaluate_operation(session.state(), policies, &mut call);
        let skill_shell =
            harness == HookHarness::Claude && payload["hook_event_name"] == "PreSkillShellCommand";
        let shell_denial = (skill_shell || call.action.kind == ActionKind::ShellExec)
            && decision.kind != DecisionKind::Deny;
        if shell_denial {
            decision = Decision::deny(
                DenyViolation::MissingCapability,
                None,
                Some("Shell execution requires the isolated Airlock sandbox".to_owned()),
            );
            pending = None;
        }
        store.append_decision(
            session_id,
            "hook:pre",
            session.state(),
            &call,
            &decision,
            shell_denial,
        )?;
        if let Some(pending) = pending {
            let reservation = HookReservation {
                tool_use_id: request.tool_use_id.to_owned(),
                action_hash: pending.call.action_hash.clone(),
                result_context: Some(request.result_context(workspace, &scope, &pending.call)),
                awaiting_redaction: false,
            };
            session.reserve(&pending, Some(reservation))?;
        }
        return Ok(format_pre_response(
            harness,
            session_id,
            &decision,
            &call.action_hash,
        ));
    }

    let context = request
        .match_result(session.pending_hook(), workspace, cwd, &scope)?
        .ok_or("tool result does not match the authorized in-flight operation")?;
    let result_field = if phase == HookPhase::Failed {
        "error"
    } else {
        "tool_response"
    };
    let result = payload.get(result_field).ok_or("missing tool result")?;
    let (output, next_state) = evaluate_hook_result(session.state(), &context, result);
    if harness == HookHarness::Claude && output == OutputAction::RedactSecrets {
        // Claude can stop after this hook commits but before it accepts the replacement.
        // Keep the reservation until the matching host batch confirms clean output.
        session.await_redaction_verification(next_state)?;
    } else if !session
        .pending_hook()
        .is_some_and(|reservation| reservation.awaiting_redaction)
    {
        session.complete(next_state)?;
    }
    if output != OutputAction::RedactSecrets {
        return Ok(json!({}));
    }

    let mut replacement = result.clone();
    redact_json(&mut replacement);
    Ok(match harness {
        HookHarness::Claude if phase == HookPhase::Failed => json!({
            "systemMessage": "Airlock detected sensitive data in the tool error. The session is marked Secret."
        }),
        HookHarness::Claude => json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": replacement
            }
        }),
        HookHarness::Codex => json!({
            "output_action": "RedactSecrets",
            "redacted_output": replacement
        }),
    })
}

fn require_claude_event(harness: HookHarness, payload: &Value, event: &str) -> Result<(), String> {
    if harness == HookHarness::Claude && payload["hook_event_name"] == event {
        Ok(())
    } else {
        Err(format!("expected Claude {event} hook payload"))
    }
}

struct HookRequest<'a> {
    tool_use_id: &'a str,
    tool_name: &'a str,
    tool_input: &'a Value,
}

impl<'a> HookRequest<'a> {
    fn parse(payload: &'a Value) -> Result<Self, String> {
        Ok(Self {
            tool_use_id: required_str(payload, "tool_use_id")?,
            tool_name: required_str(payload, "tool_name")?,
            tool_input: payload
                .get("tool_input")
                .filter(|v| v.is_object())
                .ok_or("missing tool_input")?,
        })
    }

    fn classify(&self, workspace: &str, cwd: &Path, scope: &Value) -> Result<ToolCall, String> {
        classify_tool_call(self.tool_name, self.tool_input, workspace, cwd, scope)
    }

    fn request_hash(&self, workspace: &str, scope: &Value) -> String {
        // Host cwd and resource resolution can change once the call runs.
        let request = json!([
            "airlock-hook-request-v1",
            scope,
            workspace,
            self.tool_name,
            self.tool_input
        ]);
        hash_operation(request.to_string().as_bytes())
    }

    fn result_context(&self, workspace: &str, scope: &Value, call: &ToolCall) -> HookResultContext {
        HookResultContext {
            request_hash: self.request_hash(workspace, scope),
            resource_label: call.resource.label,
            is_source: call.is_source,
        }
    }

    fn match_result(
        &self,
        reservation: Option<&HookReservation>,
        workspace: &str,
        cwd: &Path,
        scope: &Value,
    ) -> Result<Option<HookResultContext>, String> {
        let Some(reservation) = reservation.filter(|r| r.tool_use_id == self.tool_use_id) else {
            return Ok(None);
        };
        if let Some(context) = &reservation.result_context {
            return Ok(
                (context.request_hash == self.request_hash(workspace, scope))
                    .then(|| context.clone()),
            );
        }

        // Existing reservations have only the original action hash.
        let call = self.classify(workspace, cwd, scope)?;
        Ok((call.action_hash == reservation.action_hash)
            .then(|| self.result_context(workspace, scope, &call)))
    }
}

fn evaluate_hook_result(
    state: &SessionState,
    context: &HookResultContext,
    result: &Value,
) -> (OutputAction, SessionState) {
    let meta = classify_output(context.resource_label, &result.to_string());
    apply_result_taint(state, context.is_source, &meta)
}

fn required_str<'a>(payload: &'a Value, field: &str) -> Result<&'a str, String> {
    payload[field]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("missing hook {field}"))
}

fn redact_json(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_secrets(text),
        Value::Array(items) => items.iter_mut().for_each(redact_json),
        Value::Object(fields) => {
            for (key, mut child) in std::mem::take(fields) {
                redact_json(&mut child);
                fields.insert(redact_secrets(&key), child);
            }
        }
        _ => {}
    }
}

fn format_pre_response(
    harness: HookHarness,
    session_id: &str,
    dec: &Decision,
    action_hash: &str,
) -> Value {
    // Harness permission prompts cannot mint Airlock approvals or reserve this operation.
    let permission = if dec.kind == DecisionKind::Allow {
        "allow"
    } else {
        "deny"
    };
    let mut reason = format!(
        "Airlock {permission} ({:?}, action_hash={action_hash}). {}",
        dec.violation,
        dec.remediation.as_deref().unwrap_or(""),
    );
    if let Some(hint) = approval_hint(session_id, action_hash, dec) {
        reason.push(' ');
        reason.push_str(&hint);
    }
    match harness {
        HookHarness::Claude => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": permission,
                "permissionDecisionReason": reason
            }
        }),
        HookHarness::Codex => json!({
            "decision": permission,
            "reason": reason,
            "violation": dec.violation,
            "action_hash": action_hash
        }),
    }
}
