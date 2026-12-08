use std::path::Path;

use airlock_core::canon::redact_secrets;
use airlock_core::eval::post_eval;
use airlock_core::types::{
    ActionKind, Decision, DecisionKind, DenyViolation, OutputAction, PendingOp, PolicySet,
};
use serde_json::{Value, json};

use crate::classifier::{classify_result_meta, classify_tool_call};
use crate::store::{
    HookReservation, SessionStore, all_default_caps, approval_hint, evaluate_operation,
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
}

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
    let tool_use_id = required_str(payload, "tool_use_id")?;
    let tool_name = required_str(payload, "tool_name")?;
    let tool_input = payload
        .get("tool_input")
        .filter(|v| v.is_object())
        .ok_or("missing tool_input")?;
    let scope = json!([
        "hook",
        match harness {
            HookHarness::Claude => "claude",
            HookHarness::Codex => "codex",
        }
    ]);
    let cwd = Path::new(payload["cwd"].as_str().unwrap_or(workspace));
    let mut call = classify_tool_call(tool_name, tool_input, workspace, cwd, &scope);
    let reservation = HookReservation {
        tool_use_id: tool_use_id.to_owned(),
        action_hash: call.action_hash.clone(),
    };
    let mut session = store.lock_session(session_id, "hook-user", all_default_caps())?;

    if phase == HookPhase::Pre {
        if session.pending_hook().is_some() {
            return Err(
                "Airlock is waiting for the previous tool result in this session".to_owned(),
            );
        }
        let (mut decision, mut pending) = evaluate_operation(session.state(), policies, &mut call);
        let shell_denial =
            call.action.kind == ActionKind::ShellExec && decision.kind != DecisionKind::Deny;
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
            session.reserve(&pending, Some(reservation))?;
        }
        return Ok(format_pre_response(
            harness,
            session_id,
            &decision,
            &call.action_hash,
        ));
    }

    if session.pending_hook() != Some(&reservation) {
        return Err("tool result does not match the authorized in-flight operation".to_owned());
    }
    let result_field = if phase == HookPhase::Failed {
        "error"
    } else {
        "tool_response"
    };
    let result = payload.get(result_field).ok_or("missing tool result")?;
    let meta = classify_result_meta(&call, &result.to_string());
    let pending = PendingOp {
        call,
        consumed_nonce: None,
    };
    let (output, next_state) = post_eval(session.state(), &pending, &meta);
    session.complete(next_state)?;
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
