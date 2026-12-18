use std::path::Path;

use airlock_core::canon::{canonicalize_host, detect_secrets, hash_operation, resolve_file_path};
use airlock_core::lattice::{Conf, Integ, SecurityLabel};
use airlock_core::types::{Action, ActionKind, Resource, ResourceKind, ResultMeta, ToolCall};
use serde_json::{Value, json};

/// Classifies an incoming tool call (from MCP `tools/call` or a harness hook)
/// into a canonical `ToolCall` for `airlock-core`.
pub(crate) fn classify_tool_call(
    tool_name: &str,
    args: &Value,
    workspace: &str,
    cwd: &Path,
    scope: &Value,
) -> Result<ToolCall, String> {
    let lower = tool_name.to_ascii_lowercase();
    let approval_nonce = args
        .get("_airlock_nonce")
        .and_then(|v| v.as_str())
        .map(str::to_owned);

    let claude_monitor = lower == "monitor" && scope[0] == "hook" && scope[1] == "claude";
    let (action_kind, res_kind, raw_res, is_source, is_sink) = if claude_monitor
        || lower.contains("bash")
        || lower.contains("shell")
        || lower.contains("exec")
        || lower.contains("command")
    {
        let cmd = extract_str(args, &["command", "cmd", "script"])
            .unwrap_or_else(|| tool_name.to_owned());
        (
            ActionKind::ShellExec,
            ResourceKind::Command,
            cmd,
            true,
            true,
        )
    } else if lower.contains("read") || lower == "cat" || lower == "view_file" || lower == "grep" {
        (
            ActionKind::FsRead,
            ResourceKind::FilePath,
            file_resource(args, workspace, cwd)?,
            true,
            false,
        )
    } else if lower.contains("write") || lower.contains("edit") || lower.contains("delete") {
        (
            ActionKind::FsWrite,
            ResourceKind::FilePath,
            file_resource(args, workspace, cwd)?,
            false,
            true,
        )
    } else if lower.contains("fetch")
        || lower.contains("http")
        || lower.contains("curl")
        || lower.contains("web")
    {
        let u = extract_str(args, &["url", "uri", "host", "endpoint"])
            .unwrap_or_else(|| "unknown.invalid".to_owned());
        (
            ActionKind::NetRequest,
            ResourceKind::Host,
            canonicalize_host(&u),
            true,
            true,
        )
    } else {
        (
            ActionKind::McpCall,
            ResourceKind::McpTool,
            tool_name.to_owned(),
            true,
            true,
        )
    };

    let res_label = classify_resource_label(res_kind, &raw_res, workspace);
    let mut operation_args = args.clone();
    if let Some(fields) = operation_args.as_object_mut() {
        fields.remove("_airlock_nonce");
    }
    let operation = json!([
        "airlock-operation-v2",
        scope,
        workspace,
        cwd,
        action_kind,
        tool_name,
        res_kind,
        raw_res,
        operation_args
    ]);
    let action_hash = hash_operation(operation.to_string().as_bytes());

    Ok(ToolCall {
        action: Action {
            kind: action_kind,
            name: tool_name.to_owned(),
        },
        resource: Resource {
            kind: res_kind,
            id: raw_res,
            label: res_label,
        },
        action_hash,
        is_sink,
        is_source,
        approval_nonce,
    })
}

fn file_resource(args: &Value, workspace: &str, cwd: &Path) -> Result<String, String> {
    let path = extract_str(args, &["path", "file_path", "file", "target"])
        .unwrap_or_else(|| workspace.to_owned());
    resolve_file_path(&cwd.join(path))
        .map_err(|err| format!("Airlock could not resolve the file resource: {err}"))?
        .into_os_string()
        .into_string()
        .map_err(|_| "Airlock file resource must resolve to a UTF-8 path".to_owned())
}

pub fn classify_resource_label(
    kind: ResourceKind,
    canonical_id: &str,
    workspace: &str,
) -> SecurityLabel {
    match kind {
        ResourceKind::FilePath => {
            let lower = canonical_id.to_ascii_lowercase();
            if lower.contains(".env")
                || lower.contains(".ssh")
                || lower.contains("id_rsa")
                || lower.contains("secret")
                || lower.contains("credentials")
                || lower.contains(".aws/")
            {
                SecurityLabel {
                    conf: Conf::Secret,
                    integ: Integ::Trusted,
                }
            } else if Path::new(canonical_id).starts_with(workspace) {
                SecurityLabel {
                    conf: Conf::Internal,
                    integ: Integ::Trusted,
                }
            } else {
                SecurityLabel {
                    conf: Conf::Internal,
                    integ: Integ::Untrusted,
                }
            }
        }
        ResourceKind::Host => {
            let lower = canonical_id.to_ascii_lowercase();
            if lower == "localhost" || lower == "127.0.0.1" {
                SecurityLabel {
                    conf: Conf::Internal,
                    integ: Integ::Verified,
                }
            } else {
                SecurityLabel {
                    conf: Conf::Public,
                    integ: Integ::Untrusted,
                }
            }
        }
        ResourceKind::Command => SecurityLabel {
            conf: Conf::Internal,
            integ: Integ::Trusted,
        },
        ResourceKind::McpTool | ResourceKind::Repo => SecurityLabel {
            conf: Conf::Public,
            integ: Integ::Verified,
        },
    }
}

/// Builds `ResultMeta` from raw tool output text, elevating confidentiality if secrets are found.
pub fn classify_result_meta(call: &ToolCall, output_text: &str) -> ResultMeta {
    classify_output(call.resource.label, output_text)
}

pub(crate) fn classify_output(resource_label: SecurityLabel, output_text: &str) -> ResultMeta {
    let has_secret = detect_secrets(output_text);
    let label = if has_secret {
        SecurityLabel {
            conf: Conf::Secret,
            integ: resource_label.integ,
        }
    } else {
        resource_label
    };
    ResultMeta {
        label,
        contains_secret: has_secret,
    }
}

fn extract_str(args: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = args.get(*k).and_then(|v| v.as_str()) {
            return Some(s.to_owned());
        }
    }
    None
}
