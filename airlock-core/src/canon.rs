use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::types::{ActionKind, ResourceKind};

/// Normalizes a path for display, with a lexical fallback when resolution fails.
pub fn canonicalize_path(raw: &str) -> String {
    let p = Path::new(raw);
    fs::canonicalize(p)
        .unwrap_or_else(|_| lexical_normalize(p))
        .to_string_lossy()
        .into_owned()
}

/// Resolves existing ancestors before appending any components that do not exist yet.
pub fn resolve_file_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut candidate = absolute.as_path();
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(candidate) {
            Ok(mut resolved) => {
                if !missing.is_empty() && !fs::metadata(&resolved)?.is_dir() {
                    return Err(ErrorKind::NotADirectory.into());
                }
                resolved.extend(missing.into_iter().rev());
                return Ok(resolved);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                match fs::symlink_metadata(candidate) {
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                    // An existing entry with an unresolved target cannot be treated as absent.
                    Ok(_) => return Err(err),
                }
                let Some((parent, name)) = candidate.parent().zip(candidate.file_name()) else {
                    return Err(err);
                };
                missing.push(name);
                candidate = parent;
            }
            Err(err) => return Err(err),
        }
    }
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
