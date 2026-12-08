use std::collections::HashSet;

use crate::lattice::{Conf, Integ};
use crate::types::{ActionKind, Effect, Policy, PolicyCond, PolicySet, ResourceKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    EmptyPolicyId,
    DuplicatePolicyId(String),
    EmptyActionKinds(String),
    EmptyResourceKinds(String),
    EmptyResourcePrefix(String),
    ConditionTooDeep { id: String, max_depth: usize },
}

pub const MAX_COND_DEPTH: usize = 32;

pub fn cond_depth(cond: &PolicyCond) -> usize {
    match cond {
        PolicyCond::Always
        | PolicyCond::SessionConfAtLeast { .. }
        | PolicyCond::SessionIntegAtMost { .. }
        | PolicyCond::ResourcePrefix { .. } => 1,
        PolicyCond::And { lhs, rhs } | PolicyCond::Or { lhs, rhs } => {
            1 + cond_depth(lhs).max(cond_depth(rhs))
        }
        PolicyCond::Not { inner } => 1 + cond_depth(inner),
    }
}

pub fn has_empty_prefix(cond: &PolicyCond) -> bool {
    match cond {
        PolicyCond::Always
        | PolicyCond::SessionConfAtLeast { .. }
        | PolicyCond::SessionIntegAtMost { .. } => false,
        PolicyCond::ResourcePrefix { prefix } => prefix.is_empty(),
        PolicyCond::And { lhs, rhs } | PolicyCond::Or { lhs, rhs } => {
            has_empty_prefix(lhs) || has_empty_prefix(rhs)
        }
        PolicyCond::Not { inner } => has_empty_prefix(inner),
    }
}

pub fn validate_policy(p: &Policy) -> Vec<ValidationError> {
    let mut errs = Vec::new();
    if p.id.is_empty() {
        errs.push(ValidationError::EmptyPolicyId);
    }
    if p.action_kinds.is_empty() {
        errs.push(ValidationError::EmptyActionKinds(p.id.clone()));
    }
    if p.resource_kinds.is_empty() {
        errs.push(ValidationError::EmptyResourceKinds(p.id.clone()));
    }
    if has_empty_prefix(&p.cond) {
        errs.push(ValidationError::EmptyResourcePrefix(p.id.clone()));
    }
    if cond_depth(&p.cond) > MAX_COND_DEPTH {
        errs.push(ValidationError::ConditionTooDeep {
            id: p.id.clone(),
            max_depth: MAX_COND_DEPTH,
        });
    }
    errs
}

pub fn validate_policy_set(policies: &[Policy]) -> Vec<ValidationError> {
    let mut errs = Vec::new();
    let mut seen = HashSet::new();
    for p in policies {
        if !p.id.is_empty() && !seen.insert(p.id.clone()) {
            errs.push(ValidationError::DuplicatePolicyId(p.id.clone()));
        }
    }
    for p in policies {
        errs.extend(validate_policy(p));
    }
    errs
}

/// Parses a Cedar-inspired `airlock.policy` DSL into a `PolicySet`:
///
/// ```text
/// permit(id = "allow-workspace-read", actions = [FsRead], resources = [FilePath])
///   when { resource.prefix("/workspace") };
/// forbid(id = "block-exfil", actions = [NetRequest], resources = [Host])
///   when { session.conf >= Secret };
/// ```
pub fn parse_policy_dsl(input: &str) -> Result<PolicySet, String> {
    let cleaned = strip_comments(input);
    let mut policies = Vec::new();
    for raw_stmt in cleaned.split(';') {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() {
            continue;
        }
        policies.push(parse_statement(stmt)?);
    }
    Ok(policies)
}

fn strip_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for line in input.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn parse_statement(stmt: &str) -> Result<Policy, String> {
    let (effect, rest) = if let Some(r) = stmt.strip_prefix("permit") {
        (Effect::Permit, r.trim_start())
    } else if let Some(r) = stmt.strip_prefix("forbid") {
        (Effect::Forbid, r.trim_start())
    } else if let Some(r) = stmt.strip_prefix("require_approval") {
        (Effect::RequireApproval, r.trim_start())
    } else {
        return Err(format!(
            "expected 'permit', 'forbid', or 'require_approval' at: {stmt}"
        ));
    };

    let open = rest
        .find('(')
        .ok_or_else(|| format!("expected '(' in policy: {stmt}"))?;
    let close = find_matching_delim(rest, open, '(', ')')
        .ok_or_else(|| format!("unclosed '(' in policy: {stmt}"))?;

    let header = &rest[open + 1..close];
    let tail = rest[close + 1..].trim();

    let (id, action_kinds, resource_kinds) = parse_header(header)?;
    let cond = if tail.is_empty() {
        PolicyCond::Always
    } else if let Some(after_when) = tail.strip_prefix("when") {
        let after_when = after_when.trim();
        let b_open = after_when
            .find('{')
            .ok_or_else(|| format!("expected '{{' after 'when' in policy '{id}'"))?;
        let b_close = find_matching_delim(after_when, b_open, '{', '}')
            .ok_or_else(|| format!("unclosed '{{' in policy '{id}'"))?;
        let cond_str = after_when[b_open + 1..b_close].trim();
        if !after_when[b_close + 1..].trim().is_empty() {
            return Err(format!("unexpected trailing tokens in policy '{id}'"));
        }
        parse_cond(cond_str)?
    } else {
        return Err(format!("unexpected clause '{tail}' in policy '{id}'"));
    };

    Ok(Policy {
        id,
        effect,
        action_kinds,
        resource_kinds,
        cond,
    })
}

fn find_matching_delim(s: &str, open_idx: usize, open_ch: char, close_ch: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_str = false;
    for (idx, ch) in s[open_idx..].char_indices() {
        if ch == '"' {
            in_str = !in_str;
            continue;
        }
        if in_str {
            continue;
        }
        if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(open_idx + idx);
            }
        }
    }
    None
}

fn parse_header(header: &str) -> Result<(String, Vec<ActionKind>, Vec<ResourceKind>), String> {
    let mut id: Option<String> = None;
    let mut actions: Option<Vec<ActionKind>> = None;
    let mut resources: Option<Vec<ResourceKind>> = None;

    for part in split_top_level(header, ',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("expected key = value in header: {part}"))?;
        let key = k.trim();
        let val = v.trim();
        match key {
            "id" => id = Some(parse_quoted_str(val)?),
            "actions" => actions = Some(parse_action_list(val)?),
            "resources" => resources = Some(parse_resource_list(val)?),
            other => return Err(format!("unknown policy header field '{other}'")),
        }
    }

    Ok((
        id.ok_or_else(|| "missing 'id' in policy header".to_owned())?,
        actions.ok_or_else(|| "missing 'actions' in policy header".to_owned())?,
        resources.ok_or_else(|| "missing 'resources' in policy header".to_owned())?,
    ))
}

fn split_top_level(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch == '"' {
            in_str = !in_str;
        } else if !in_str {
            match ch {
                '[' | '(' | '{' => depth += 1,
                ']' | ')' | '}' => depth = depth.saturating_sub(1),
                c if c == sep && depth == 0 => {
                    parts.push(&s[start..idx]);
                    start = idx + ch.len_utf8();
                }
                _ => {}
            }
        }
    }
    parts.push(&s[start..]);
    parts
}

fn parse_quoted_str(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Ok(s[1..s.len() - 1].to_owned())
    } else {
        Err(format!("expected quoted string, got: {s}"))
    }
}

fn parse_action_list(s: &str) -> Result<Vec<ActionKind>, String> {
    let inner = strip_brackets(s)?;
    let mut out = Vec::new();
    for item in inner.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let kind = match item {
            "FsRead" => ActionKind::FsRead,
            "FsWrite" => ActionKind::FsWrite,
            "NetRequest" => ActionKind::NetRequest,
            "ShellExec" => ActionKind::ShellExec,
            "McpCall" => ActionKind::McpCall,
            "SubagentSpawn" => ActionKind::SubagentSpawn,
            "Declassify" => ActionKind::Declassify,
            "Endorse" => ActionKind::Endorse,
            other => return Err(format!("unknown ActionKind '{other}'")),
        };
        out.push(kind);
    }
    Ok(out)
}

fn parse_resource_list(s: &str) -> Result<Vec<ResourceKind>, String> {
    let inner = strip_brackets(s)?;
    let mut out = Vec::new();
    for item in inner.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let kind = match item {
            "FilePath" => ResourceKind::FilePath,
            "Host" => ResourceKind::Host,
            "McpTool" => ResourceKind::McpTool,
            "Repo" => ResourceKind::Repo,
            "Command" => ResourceKind::Command,
            other => return Err(format!("unknown ResourceKind '{other}'")),
        };
        out.push(kind);
    }
    Ok(out)
}

fn strip_brackets(s: &str) -> Result<&str, String> {
    let s = s.trim();
    if s.starts_with('[') && s.ends_with(']') {
        Ok(&s[1..s.len() - 1])
    } else {
        Err(format!("expected '[...]', got: {s}"))
    }
}

fn parse_cond(s: &str) -> Result<PolicyCond, String> {
    let s = s.trim();
    if s == "true" || s == "always" {
        return Ok(PolicyCond::Always);
    }
    if let Some(parts) = split_binary_op(s, "||") {
        let lhs = parse_cond(parts.0)?;
        let rhs = parse_cond(parts.1)?;
        return Ok(PolicyCond::Or {
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        });
    }
    if let Some(parts) = split_binary_op(s, "&&") {
        let lhs = parse_cond(parts.0)?;
        let rhs = parse_cond(parts.1)?;
        return Ok(PolicyCond::And {
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        });
    }
    if let Some(rest) = s.strip_prefix('!') {
        return Ok(PolicyCond::Not {
            inner: Box::new(parse_cond(rest)?),
        });
    }
    if s.starts_with('(')
        && s.ends_with(')')
        && let Some(close) = find_matching_delim(s, 0, '(', ')')
        && close == s.len() - 1
    {
        return parse_cond(&s[1..s.len() - 1]);
    }
    if let Some(rest) = s.strip_prefix("resource.prefix(") {
        let arg = rest
            .strip_suffix(')')
            .ok_or_else(|| format!("unclosed resource.prefix(...): {s}"))?;
        return Ok(PolicyCond::ResourcePrefix {
            prefix: parse_quoted_str(arg)?,
        });
    }
    if let Some(rest) = s.strip_prefix("session.conf") {
        let rhs = rest
            .trim()
            .strip_prefix(">=")
            .ok_or_else(|| format!("expected '>=' after session.conf: {s}"))?
            .trim();
        let conf = match rhs {
            "Public" => Conf::Public,
            "Internal" => Conf::Internal,
            "Secret" => Conf::Secret,
            other => return Err(format!("unknown Conf '{other}'")),
        };
        return Ok(PolicyCond::SessionConfAtLeast { conf });
    }
    if let Some(rest) = s.strip_prefix("session.integ") {
        let rhs = rest
            .trim()
            .strip_prefix("<=")
            .ok_or_else(|| format!("expected '<=' after session.integ: {s}"))?
            .trim();
        let integ = match rhs {
            "Untrusted" => Integ::Untrusted,
            "Verified" => Integ::Verified,
            "Trusted" => Integ::Trusted,
            other => return Err(format!("unknown Integ '{other}'")),
        };
        return Ok(PolicyCond::SessionIntegAtMost { integ });
    }
    Err(format!("invalid condition expression: {s}"))
}

fn split_binary_op<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0usize;
    let mut in_str = false;
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut i = 0usize;
    while i + op_bytes.len() <= bytes.len() {
        let ch = bytes[i] as char;
        if ch == '"' {
            in_str = !in_str;
        } else if !in_str {
            match ch {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ if depth == 0 && &bytes[i..i + op_bytes.len()] == op_bytes => {
                    return Some((&s[..i], &s[i + op_bytes.len()..]));
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}
