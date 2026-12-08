use airlock_core::canon::redact_secrets;
use airlock_core::eval::{post_eval, pre_eval};
use airlock_core::types::{Decision, DecisionKind, OutputAction, PendingOp, PolicySet};
use serde_json::{Value, json};

use crate::classifier::{classify_result_meta, classify_tool_call};
use crate::store::{AuditEvent, SessionStore, all_default_caps};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookHarness {
    Claude,
    Codex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPhase {
    Pre,
    Post,
}

/// Evaluates a Claude Code / Codex CLI hook JSON payload and returns the harness response JSON.
pub fn handle_hook_json(
    store: &SessionStore,
    policies: &PolicySet,
    harness: HookHarness,
    phase: HookPhase,
    workspace: &str,
    payload: &Value,
) -> Result<Value, String> {
    let session_id = payload
        .get("session_id")
        .and_then(|v| v.as_str())
        .unwrap_or("default-session");
    let tool_name = payload
        .get("tool_name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let tool_input = payload.get("tool_input").cloned().unwrap_or(json!({}));

    let call = classify_tool_call(tool_name, &tool_input, workspace);
    let mut state = store.load_or_init(session_id, "hook-user", all_default_caps())?;

    match phase {
        HookPhase::Pre => {
            let (dec, _pending) = pre_eval(&state, policies, &call);
            store.append_audit(&AuditEvent {
                session_id,
                phase: "hook:pre",
                tool_name,
                resource_id: &call.resource.id,
                action_hash: &call.action_hash,
                decision: &dec,
                output_action: OutputAction::PassThrough,
                label: state.label,
            })?;
            Ok(format_hook_response(harness, &dec, &call.action_hash))
        }
        HookPhase::Post => {
            let tool_response = payload
                .get("tool_response")
                .map(|v| match v.as_str() {
                    Some(s) => s.to_owned(),
                    None => v.to_string(),
                })
                .unwrap_or_default();

            let (dec, pending_opt) = pre_eval(&state, policies, &call);
            let pending = pending_opt.unwrap_or(PendingOp {
                call: call.clone(),
                consumed_nonce: None,
            });
            let res_meta = classify_result_meta(&call, &tool_response);
            let (out_act, next_state) = post_eval(&state, &pending, &res_meta);
            state = next_state;
            store.save(session_id, &state)?;
            store.append_audit(&AuditEvent {
                session_id,
                phase: "hook:post",
                tool_name,
                resource_id: &call.resource.id,
                action_hash: &call.action_hash,
                decision: &dec,
                output_action: out_act,
                label: state.label,
            })?;

            if out_act == OutputAction::RedactSecrets {
                Ok(json!({
                    "output_action": "RedactSecrets",
                    "redacted_output": redact_secrets(&tool_response),
                    "session_label": state.label
                }))
            } else {
                Ok(json!({
                    "output_action": "PassThrough",
                    "session_label": state.label
                }))
            }
        }
    }
}

fn format_hook_response(harness: HookHarness, dec: &Decision, action_hash: &str) -> Value {
    let permission = match dec.kind {
        DecisionKind::Allow => "allow",
        DecisionKind::Deny => "deny",
        DecisionKind::RequireApproval => "ask",
    };
    let reason = dec
        .remediation
        .clone()
        .unwrap_or_else(|| format!("Airlock decision: {permission} (action_hash={action_hash})"));

    match harness {
        HookHarness::Claude => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": permission,
                "permissionDecisionReason": reason,
                "airlockViolation": dec.violation,
                "actionHash": action_hash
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
