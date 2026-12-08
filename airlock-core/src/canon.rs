use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::types::{ActionKind, ResourceKind};

/// Lexically normalizes a filesystem path, collapsing `.`, `..`, and redundant separators.
/// If the path exists on disk, resolves symlinks via `std::fs::canonicalize` to prevent
/// symlink-escape attacks.
pub fn canonicalize_path(raw: &str) -> String {
    let p = Path::new(raw);
    if let Ok(resolved) = std::fs::canonicalize(p) {
        return resolved.to_string_lossy().into_owned();
    }
    lexical_normalize(p).to_string_lossy().into_owned()
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut is_abs = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => {
                is_abs = true;
                out.push(Component::RootDir.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !is_abs {
                    out.push("..");
                } else if is_abs && out.as_os_str().is_empty() {
                    out.push(Component::RootDir.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Normalizes a hostname or URL to lowercase host (stripping trailing dots and default scheme).
pub fn canonicalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Computes a deterministic SHA-256 hash binding an approval token to `(action_kind, action_name, resource_kind, resource_id)`.
pub fn compute_action_hash(
    action_kind: ActionKind,
    action_name: &str,
    resource_kind: ResourceKind,
    resource_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!(
        "{action_kind:?}:{action_name}:{resource_kind:?}:{resource_id}"
    ));
    hex::encode(hasher.finalize())
}

/// Hashes a normalized operation envelope without depending on delimiter escaping.
pub fn hash_operation(operation: &[u8]) -> String {
    hex::encode(Sha256::digest(operation))
}

/// Detects common high-entropy / credential patterns in tool outputs for `ResultMeta.contains_secret`.
pub fn detect_secrets(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "AKIA",
        "ASIA",
        "ghp_",
        "gho_",
        "github_pat_",
        "sk-ant-",
        "sk-proj-",
        "xoxb-",
        "xoxp-",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "AWS_SECRET_ACCESS_KEY",
    ];
    PREFIXES.iter().any(|p| text.contains(p))
}

/// Redacts recognized secret prefixes/lines from tool output when `OutputAction::RedactSecrets` is returned.
pub fn redact_secrets(text: &str) -> String {
    if !detect_secrets(text) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if detect_secrets(line) {
            out.push_str("[REDACTED BY AIRLOCK: sensitive credential detected]\n");
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}
