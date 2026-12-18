use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use airlock_core::canon::detect_secrets;
use airlock_core::eval::post_eval;
use airlock_core::types::{
    ActionKind, Decision, DecisionKind, DenyViolation, OutputAction, PolicySet, ToolCall,
};
use serde_json::{Value, json};

use crate::classifier::{classify_result_meta, classify_tool_call};
use crate::store::{SessionStore, all_default_caps, evaluate_operation};

const MAX_MESSAGE_BYTES: u64 = 1024 * 1024;
const MAX_NOTIFICATION_LINES: usize = 64;

/// Proxies a serial stdio tools session to an operator-trusted MCP server.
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
    let cwd = std::env::current_dir()
        .map_err(|e| format!("failed to determine upstream working directory: {e}"))?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn upstream MCP server: {e}"))?;

    let result = (|| {
        let mut upstream_in = BufWriter::new(child.stdin.take().ok_or("missing upstream stdin")?);
        let mut upstream_out =
            BufReader::new(child.stdout.take().ok_or("missing upstream stdout")?);
        let mut client_in = std::io::stdin().lock();
        let mut client_out = BufWriter::new(std::io::stdout().lock());
        let scope = json!(["mcp", upstream_cmd]);
        let mut list_cursor: Option<Value> = None;

        while let Some(line) = read_line(&mut client_in)? {
            let msg: Value = match serde_json::from_str(&line) {
                Ok(msg) => msg,
                Err(_) => {
                    write_json_line(
                        &mut client_out,
                        &rpc_error(&Value::Null, -32700, "Invalid JSON"),
                    )?;
                    continue;
                }
            };

            let response = match (msg["method"].as_str(), msg.get("id")) {
                (Some("notifications/initialized"), None) if msg["jsonrpc"] == "2.0" => {
                    write_json_line(
                        &mut upstream_in,
                        &json!({
                            "jsonrpc": "2.0", "method": "notifications/initialized"
                        }),
                    )?;
                    continue;
                }
                (_, None) if msg["jsonrpc"] == "2.0" && msg["method"].is_string() => continue,
                (Some(method), Some(id))
                    if msg["jsonrpc"] == "2.0" && (id.is_string() || id.is_number()) =>
                {
                    let mut upstream = Upstream {
                        input: &mut upstream_in,
                        output: &mut upstream_out,
                    };
                    match method {
                        "tools/call" => {
                            let ctx = ToolContext {
                                store,
                                policies,
                                session_id,
                                workspace,
                                cwd: &cwd,
                                scope: &scope,
                            };
                            handle_tool_call(&ctx, &mut upstream, msg.clone(), id)?
                        }
                        "tools/list"
                            if msg["params"].get("cursor").is_some()
                                && msg["params"].get("cursor") != list_cursor.as_ref() =>
                        {
                            rpc_error(id, -32602, "Unknown discovery cursor")
                        }
                        "initialize" | "tools/list" | "ping" => {
                            let request = discovery_request(method, id, &msg["params"]);
                            let response = upstream.request(&request, id)?;
                            let response = discovery_response(method, id, response);
                            if method == "tools/list" {
                                list_cursor = response["result"].get("nextCursor").cloned();
                            }
                            response
                        }
                        _ => rpc_error(
                            id,
                            -32601,
                            "Method outside Airlock's tools-only MCP surface",
                        ),
                    }
                }
                _ => rpc_error(&Value::Null, -32600, "Invalid JSON-RPC request"),
            };
            write_json_line(&mut client_out, &response)?;
        }
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}

struct Upstream<'a, W, R> {
    input: &'a mut W,
    output: &'a mut R,
}

impl<W: Write, R: BufRead> Upstream<'_, W, R> {
    fn request(&mut self, msg: &Value, id: &Value) -> Result<Value, String> {
        write_json_line(self.input, msg)?;
        for _ in 0..=MAX_NOTIFICATION_LINES {
            let line = read_line(self.output)?.ok_or("upstream closed before responding")?;
            let response: Value =
                serde_json::from_str(&line).map_err(|_| "invalid upstream JSON")?;
            if response["jsonrpc"] != "2.0" {
                return Err("invalid upstream JSON-RPC version".to_owned());
            }
            if response.get("id").is_none() && response["method"].is_string() {
                // Notifications are outside the mediated response. Do not expose their contents.
                continue;
            }
            if response.get("id") != Some(id)
                || response.get("method").is_some()
                || (response.get("result").is_some() == response.get("error").is_some())
            {
                return Err("unexpected upstream message for pending MCP request".to_owned());
            }
            return Ok(response);
        }
        Err("too many upstream notifications before response".to_owned())
    }
}

struct ToolContext<'a> {
    store: &'a SessionStore,
    policies: &'a PolicySet,
    session_id: &'a str,
    workspace: &'a str,
    cwd: &'a Path,
    scope: &'a Value,
}

fn handle_tool_call(
    ctx: &ToolContext<'_>,
    upstream: &mut Upstream<'_, impl Write, impl BufRead>,
    msg: Value,
    id: &Value,
) -> Result<Value, String> {
    let Some(tool_name) = msg["params"]["name"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(rpc_error(id, -32602, "Tool name is required"));
    };
    let mut args = msg["params"].get("arguments").cloned().unwrap_or(json!({}));
    if !args.is_object()
        || args
            .get("_airlock_nonce")
            .is_some_and(|nonce| !nonce.is_string())
    {
        return Ok(rpc_error(
            id,
            -32602,
            "Invalid tool arguments or approval nonce",
        ));
    }
    let mut call = match classify_tool_call(tool_name, &args, ctx.workspace, ctx.cwd, ctx.scope) {
        Ok(call) => call,
        Err(reason) => return Ok(rpc_error(id, -32602, &reason)),
    };
    let mut session = ctx
        .store
        .lock_session(ctx.session_id, "mcp-user", all_default_caps())?;
    let (decision, pending) = if session.pending_hook().is_some() {
        return Ok(rpc_error(
            id,
            -32000,
            "Airlock session has a pending hook operation",
        ));
    } else if call.action.kind == ActionKind::ShellExec {
        let reason = "Shell execution requires the isolated Airlock sandbox";
        (
            Decision::deny(
                DenyViolation::MissingCapability,
                None,
                Some(reason.to_owned()),
            ),
            None,
        )
    } else {
        evaluate_operation(session.state(), ctx.policies, &mut call)
    };
    ctx.store.append_decision(
        ctx.session_id,
        "mcp:pre",
        session.state(),
        &call,
        &decision,
        call.action.kind == ActionKind::ShellExec,
    )?;
    let Some(mut pending) = pending else {
        return Ok(format_self_healing_mcp_error(
            id.clone(),
            ctx.session_id,
            &call,
            &decision,
        ));
    };

    session.reserve(&pending, None)?;
    pending.consumed_nonce = None; // Already consumed durably.
    if let Some(fields) = args.as_object_mut() {
        fields.remove("_airlock_nonce");
    }
    let forwarded = json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": tool_name, "arguments": args }
    });
    let response = upstream.request(&forwarded, id)?;
    let meta = classify_result_meta(&call, &response.to_string());
    let (output, next_state) = post_eval(session.state(), &pending, &meta);
    session.complete(next_state)?;

    let result = &response["result"];
    Ok(if output == OutputAction::RedactSecrets {
        tool_error(id, "[REDACTED BY AIRLOCK: sensitive tool result]")
    } else if response.get("error").is_some() {
        rpc_error(id, -32000, "Upstream tool failed")
    } else if supported_tool_result(result) {
        let mut result = result.clone();
        if let Some(fields) = result.as_object_mut() {
            fields.remove("_meta");
        }
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    } else {
        tool_error(id, "Airlock withheld an unsupported tool result")
    })
}

fn supported_tool_result(result: &Value) -> bool {
    result.as_object().is_some_and(|fields| {
        fields.keys().all(|key| {
            matches!(
                key.as_str(),
                "content" | "structuredContent" | "isError" | "_meta"
            )
        })
    }) && result["content"].as_array().is_some_and(|items| {
        items.iter().all(|item| {
            item["type"] == "text"
                && item["text"].is_string()
                && item.as_object().is_some_and(|fields| {
                    fields
                        .keys()
                        .all(|key| matches!(key.as_str(), "type" | "text"))
                })
        })
    }) && result.get("isError").is_none_or(Value::is_boolean)
}

fn supported_version(version: &str) -> bool {
    matches!(
        version,
        "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25"
    )
}

fn discovery_request(method: &str, id: &Value, params: &Value) -> Value {
    let mut request = json!({"jsonrpc": "2.0", "id": id, "method": method});
    if method == "initialize" {
        request["params"] = json!({
            "protocolVersion": params["protocolVersion"].as_str().filter(|version| supported_version(version)).unwrap_or("2025-11-25"),
            "clientInfo": {"name": "Airlock", "version": env!("CARGO_PKG_VERSION")},
            "capabilities": {}
        });
    } else if method == "tools/list" && params["cursor"].is_string() {
        request["params"] = json!({"cursor": params["cursor"]});
    }
    request
}

fn discovery_response(method: &str, id: &Value, response: Value) -> Value {
    if response.get("error").is_some() || detect_secrets(&response.to_string()) {
        return rpc_error(
            id,
            -32000,
            "Airlock withheld the upstream discovery response",
        );
    }
    let result = &response["result"];
    let result = match method {
        "initialize"
            if result["protocolVersion"]
                .as_str()
                .is_some_and(supported_version) =>
        {
            json!({
                "protocolVersion": result["protocolVersion"],
                "serverInfo": {"name": "Airlock MCP proxy", "version": env!("CARGO_PKG_VERSION")},
                "capabilities": { "tools": {} }
            })
        }
        "tools/list" if result["tools"].is_array() => {
            let mut list = json!({"tools": result["tools"]});
            if result["nextCursor"].is_string() {
                list["nextCursor"] = result["nextCursor"].clone();
            }
            list
        }
        "ping" => json!({}),
        _ => return rpc_error(id, -32000, "Invalid upstream discovery result"),
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn read_line(reader: &mut impl BufRead) -> Result<Option<String>, String> {
    let mut line = String::new();
    let bytes = reader
        .take(MAX_MESSAGE_BYTES + 1)
        .read_line(&mut line)
        .map_err(|e| format!("MCP read failed: {e}"))?;
    if bytes as u64 > MAX_MESSAGE_BYTES {
        return Err("MCP message is too large".to_owned());
    }
    Ok((bytes != 0).then_some(line))
}

fn write_json_line(out: &mut impl Write, val: &Value) -> Result<(), String> {
    serde_json::to_writer(&mut *out, val).map_err(|e| format!("JSON encode error: {e}"))?;
    out.write_all(b"\n")
        .and_then(|()| out.flush())
        .map_err(|e| format!("MCP write failed: {e}"))
}

fn rpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn tool_error(id: &Value, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "isError": true, "content": [{ "type": "text", "text": message }] }
    })
}

pub fn format_self_healing_mcp_error(
    id: Value,
    session_id: &str,
    call: &ToolCall,
    dec: &Decision,
) -> Value {
    let status = if dec.kind == DecisionKind::RequireApproval {
        "APPROVAL_REQUIRED"
    } else {
        "POLICY_DENIED"
    };
    let mut msg = format!(
        "[{status}] violation={:?} rule={:?} action_hash={}. {}",
        dec.violation,
        dec.rule_id,
        call.action_hash,
        dec.remediation
            .as_deref()
            .unwrap_or("Check the Airlock policy.")
    );
    if let Some(hint) = crate::store::approval_hint(session_id, &call.action_hash, dec) {
        msg.push(' ');
        msg.push_str(&hint);
    }
    tool_error(&id, &msg)
}
