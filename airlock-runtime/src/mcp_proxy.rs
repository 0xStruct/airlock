use std::io::{BufRead, BufReader, BufWriter, Write};
use std::process::{Command, Stdio};

use airlock_core::canon::redact_secrets;
use airlock_core::eval::{post_eval, pre_eval};
use airlock_core::types::{Decision, DecisionKind, OutputAction, PolicySet, ToolCall};
use serde_json::{Value, json};

use crate::classifier::{classify_result_meta, classify_tool_call};
use crate::store::{AuditEvent, SessionStore, all_default_caps};

/// Runs a transparent stdio JSON-RPC 2.0 MCP proxy wrapping `upstream_cmd`.
pub fn run_stdio_proxy(
    store: &SessionStore,
    policies: &PolicySet,
    session_id: &str,
    workspace: &str,
    upstream_cmd: &[String],
) -> Result<(), String> {
    let (program, args) = upstream_cmd
        .split_first()
        .ok_or_else(|| "missing upstream MCP server command after `--`".to_owned())?;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn upstream MCP server '{program}': {e}"))?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "missing upstream stdin".to_owned())?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing upstream stdout".to_owned())?;

    let mut up_in = BufWriter::new(child_stdin);
    let mut up_out = BufReader::new(child_stdout);

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut client_in = BufReader::new(stdin.lock());
    let mut client_out = BufWriter::new(stdout.lock());

    let mut line = String::new();
    loop {
        line.clear();
        let n = client_in
            .read_line(&mut line)
            .map_err(|e| format!("client read error: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Invalid JSON: {e}") }
                });
                write_json_line(&mut client_out, &err_resp)?;
                continue;
            }
        };

        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        if method == "tools/call" {
            let id = msg.get("id").cloned().unwrap_or(Value::Null);
            let params = msg.get("params").cloned().unwrap_or(Value::Null);
            let tool_name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let tool_args = params.get("arguments").cloned().unwrap_or(json!({}));

            let call = classify_tool_call(tool_name, &tool_args, workspace);
            let mut state = store.load_or_init(session_id, "mcp-user", all_default_caps())?;
            let (dec, pending_opt) = pre_eval(&state, policies, &call);

            if let Some(pending) = pending_opt {
                // Forward allowed call to upstream MCP server
                up_in
                    .write_all(trimmed.as_bytes())
                    .and_then(|()| up_in.write_all(b"\n"))
                    .and_then(|()| up_in.flush())
                    .map_err(|e| format!("upstream write error: {e}"))?;

                let mut up_line = String::new();
                let up_n = up_out
                    .read_line(&mut up_line)
                    .map_err(|e| format!("upstream read error: {e}"))?;
                if up_n == 0 {
                    return Err("upstream MCP server closed stdout unexpectedly".to_owned());
                }
                let mut up_resp: Value = serde_json::from_str(up_line.trim())
                    .map_err(|e| format!("upstream invalid JSON: {e}"))?;

                let raw_text = extract_mcp_text(&up_resp);
                let res_meta = classify_result_meta(&call, &raw_text);
                let (out_act, next_state) = post_eval(&state, &pending, &res_meta);
                state = next_state;
                store.save(session_id, &state)?;
                store.append_audit(&AuditEvent {
                    session_id,
                    phase: "mcp:post",
                    tool_name,
                    resource_id: &call.resource.id,
                    action_hash: &call.action_hash,
                    decision: &dec,
                    output_action: out_act,
                    label: state.label,
                })?;

                if out_act == OutputAction::RedactSecrets {
                    redact_mcp_response(&mut up_resp);
                }
                write_json_line(&mut client_out, &up_resp)?;
            } else {
                store.append_audit(&AuditEvent {
                    session_id,
                    phase: "mcp:pre",
                    tool_name,
                    resource_id: &call.resource.id,
                    action_hash: &call.action_hash,
                    decision: &dec,
                    output_action: OutputAction::PassThrough,
                    label: state.label,
                })?;
                let deny_resp = format_self_healing_mcp_error(id, session_id, &call, &dec);
                write_json_line(&mut client_out, &deny_resp)?;
            }
        } else {
            // Pass through non-tool-call requests; forward response if `id` is present
            up_in
                .write_all(trimmed.as_bytes())
                .and_then(|()| up_in.write_all(b"\n"))
                .and_then(|()| up_in.flush())
                .map_err(|e| format!("upstream write error: {e}"))?;

            if msg.get("id").is_some() {
                let mut up_line = String::new();
                let up_n = up_out
                    .read_line(&mut up_line)
                    .map_err(|e| format!("upstream read error: {e}"))?;
                if up_n == 0 {
                    break;
                }
                client_out
                    .write_all(up_line.as_bytes())
                    .and_then(|()| client_out.flush())
                    .map_err(|e| format!("client write error: {e}"))?;
            }
        }
    }

    drop(up_in);
    let _ = child.wait();
    Ok(())
}

fn write_json_line(out: &mut impl Write, val: &Value) -> Result<(), String> {
    let s = serde_json::to_string(val).map_err(|e| format!("JSON encode error: {e}"))?;
    out.write_all(s.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| format!("stdout write error: {e}"))
}

fn extract_mcp_text(resp: &Value) -> String {
    let mut buf = String::new();
    if let Some(items) = resp
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| c.as_array())
    {
        for item in items {
            if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                buf.push_str(t);
                buf.push('\n');
            }
        }
    }
    buf
}

fn redact_mcp_response(resp: &mut Value) {
    if let Some(items) = resp
        .get_mut("result")
        .and_then(|r| r.get_mut("content"))
        .and_then(|c| c.as_array_mut())
    {
        for item in items {
            if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                let redacted = redact_secrets(t);
                item["text"] = Value::String(redacted);
            }
        }
    }
}

pub fn format_self_healing_mcp_error(
    id: Value,
    session_id: &str,
    call: &ToolCall,
    dec: &Decision,
) -> Value {
    let status = match dec.kind {
        DecisionKind::RequireApproval => "APPROVAL_REQUIRED",
        DecisionKind::Deny => "POLICY_DENIED",
        DecisionKind::Allow => "ALLOWED",
    };
    let msg = format!(
        "[{status}] violation={:?} rule={:?} resource={} action_hash={}. Remediation: {} To approve once, run: airlock approve --session {} --action-hash {} --scope both",
        dec.violation,
        dec.rule_id,
        call.resource.id,
        call.action_hash,
        dec.remediation
            .as_deref()
            .unwrap_or("Adjust policy or request human approval."),
        session_id,
        call.action_hash
    );
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": true,
            "content": [{ "type": "text", "text": msg }]
        }
    })
}
