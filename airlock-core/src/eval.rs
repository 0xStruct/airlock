use crate::lattice::SecurityLabel;
use crate::types::{
    ApprovalToken, Decision, DecisionKind, DenyViolation, Effect, OutputAction, PendingOp, Policy,
    PolicyCond, Principal, Resource, ResultMeta, SessionState, StepResult, SubagentRequest,
    ToolCall, TraceResult, TraceStep,
};

pub fn eval_cond(state: &SessionState, res: &Resource, cond: &PolicyCond) -> bool {
    match cond {
        PolicyCond::Always => true,
        PolicyCond::SessionConfAtLeast { conf } => conf.leq(state.label.conf),
        PolicyCond::SessionIntegAtMost { integ } => state.label.integ.leq(*integ),
        PolicyCond::ResourcePrefix { prefix } => res.id.starts_with(prefix),
        PolicyCond::And { lhs, rhs } => eval_cond(state, res, lhs) && eval_cond(state, res, rhs),
        PolicyCond::Or { lhs, rhs } => eval_cond(state, res, lhs) || eval_cond(state, res, rhs),
        PolicyCond::Not { inner } => !eval_cond(state, res, inner),
    }
}

pub fn policy_matches(state: &SessionState, call: &ToolCall, policy: &Policy) -> bool {
    policy.action_kinds.contains(&call.action.kind)
        && policy.resource_kinds.contains(&call.resource.kind)
        && eval_cond(state, &call.resource, &policy.cond)
}

pub fn find_first_matching<'a>(
    state: &SessionState,
    call: &ToolCall,
    effect: Effect,
    policies: &'a [Policy],
) -> Option<&'a Policy> {
    policies
        .iter()
        .find(|p| p.effect == effect && policy_matches(state, call, p))
}

pub fn find_matching_approval<'a>(
    state: &'a SessionState,
    call: &ToolCall,
) -> Option<&'a ApprovalToken> {
    let nonce = call.approval_nonce.as_deref()?;
    if state.used_nonces.iter().any(|n| n == nonce) {
        return None;
    }
    state
        .approvals
        .iter()
        .find(|tok| tok.nonce == nonce && tok.action_hash == call.action_hash)
}

pub fn is_token_valid(state: &SessionState, call: &ToolCall) -> bool {
    match call.approval_nonce {
        None => true,
        Some(_) => find_matching_approval(state, call).is_some(),
    }
}

pub fn effective_label_for_sink(
    state: &SessionState,
    tok: Option<&ApprovalToken>,
) -> SecurityLabel {
    match tok {
        None => state.label,
        Some(t) => SecurityLabel {
            conf: if t.scope.covers_declassify() {
                state.label.conf.meet(t.target_label.conf)
            } else {
                state.label.conf
            },
            integ: if t.scope.covers_endorse() {
                state.label.integ.join(t.target_label.integ)
            } else {
                state.label.integ
            },
        },
    }
}

pub fn eval_policy_decision(
    policies: &[Policy],
    state: &SessionState,
    call: &ToolCall,
    has_token: bool,
) -> Decision {
    let permit = find_first_matching(state, call, Effect::Permit, policies);
    let req_app = find_first_matching(state, call, Effect::RequireApproval, policies);
    match (permit, req_app) {
        (_, Some(req_pol)) => {
            if has_token {
                Decision::allow()
            } else {
                Decision::require_approval(
                    Some(req_pol.id.clone()),
                    Some(format!(
                        "Policy '{}' requires explicit human approval.",
                        req_pol.id
                    )),
                )
            }
        }
        (Some(_), None) => Decision::allow(),
        (None, None) => Decision::deny(
            DenyViolation::DefaultDeny,
            None,
            Some("No matching permit policy found (deny-by-default).".to_owned()),
        ),
    }
}

pub fn eval_sink_check(
    state: &SessionState,
    call: &ToolCall,
    tok: Option<&ApprovalToken>,
) -> (Decision, Option<PendingOp>) {
    if call.is_sink {
        let eff = effective_label_for_sink(state, tok);
        if !eff.conf_allows_sink(call.resource.label) {
            return (
                Decision::deny(
                    DenyViolation::ConfidentialityExfiltration,
                    None,
                    Some(
                        "Session confidentiality exceeds sink clearance; explicit declassification required."
                            .to_owned(),
                    ),
                ),
                None,
            );
        }
        if !eff.integ_allows_sink(call.resource.label) {
            return (
                Decision::deny(
                    DenyViolation::IntegrityViolation,
                    None,
                    Some(
                        "Session integrity is below sink requirement; explicit endorsement required."
                            .to_owned(),
                    ),
                ),
                None,
            );
        }
    }
    (
        Decision::allow(),
        Some(PendingOp {
            call: call.clone(),
            consumed_nonce: tok.map(|t| t.nonce.clone()),
        }),
    )
}

/// Phase 1 of tool execution: authorization + sink IFC checks prior to side effects.
pub fn pre_eval(
    state: &SessionState,
    policies: &[Policy],
    call: &ToolCall,
) -> (Decision, Option<PendingOp>) {
    if state.principal.depth > state.principal.max_depth {
        return (
            Decision::deny(
                DenyViolation::DelegationDepthExceeded,
                None,
                Some("Principal delegation depth exceeds max_depth.".to_owned()),
            ),
            None,
        );
    }
    if !state.principal.caps.contains(&call.action.kind) {
        return (
            Decision::deny(
                DenyViolation::MissingCapability,
                None,
                Some("Principal lacks the required capability for this action.".to_owned()),
            ),
            None,
        );
    }
    if let Some(forbid_pol) = find_first_matching(state, call, Effect::Forbid, policies) {
        return (
            Decision::deny(
                DenyViolation::ExplicitForbid,
                Some(forbid_pol.id.clone()),
                Some(format!("Blocked by forbid policy '{}'.", forbid_pol.id)),
            ),
            None,
        );
    }
    if !is_token_valid(state, call) {
        return (
            Decision::deny(
                DenyViolation::InvalidApprovalToken,
                None,
                Some(
                    "Approval token is missing, replayed, or bound to a different action hash."
                        .to_owned(),
                ),
            ),
            None,
        );
    }
    let tok = find_matching_approval(state, call);
    let pol_dec = eval_policy_decision(policies, state, call, tok.is_some());
    if pol_dec.kind != DecisionKind::Allow {
        return (pol_dec, None);
    }
    eval_sink_check(state, call, tok)
}

/// Phase 2 of tool execution: consume single-use token, propagate result taint, decide redaction.
pub fn post_eval(
    state: &SessionState,
    pending: &PendingOp,
    res: &ResultMeta,
) -> (OutputAction, SessionState) {
    let (next_approvals, next_used) = match &pending.consumed_nonce {
        None => (state.approvals.clone(), state.used_nonces.clone()),
        Some(nonce) => {
            let approvals = state
                .approvals
                .iter()
                .filter(|t| t.nonce != *nonce)
                .cloned()
                .collect();
            let mut used = Vec::with_capacity(state.used_nonces.len() + 1);
            used.push(nonce.clone());
            used.extend(state.used_nonces.iter().cloned());
            (approvals, used)
        }
    };

    let base_label = if pending.call.is_source {
        state.label.taint_combine(res.label)
    } else {
        state.label
    };
    let final_label = if res.contains_secret {
        SecurityLabel {
            conf: base_label.conf.join(crate::lattice::Conf::Secret),
            integ: base_label.integ,
        }
    } else {
        base_label
    };
    let out_action = if res.contains_secret {
        OutputAction::RedactSecrets
    } else {
        OutputAction::PassThrough
    };
    (
        out_action,
        SessionState {
            principal: state.principal.clone(),
            label: final_label,
            approvals: next_approvals,
            used_nonces: next_used,
        },
    )
}

pub fn eval_step(state: &SessionState, policies: &[Policy], step: &TraceStep) -> StepResult {
    match pre_eval(state, policies, &step.call) {
        (dec, Some(pending)) => {
            let (out_act, next_state) = post_eval(state, &pending, &step.result);
            StepResult {
                decision: dec,
                output_action: out_act,
                state: next_state,
            }
        }
        (dec, None) => StepResult {
            decision: dec,
            output_action: OutputAction::PassThrough,
            state: state.clone(),
        },
    }
}

pub fn eval_trace(state: &SessionState, policies: &[Policy], steps: &[TraceStep]) -> TraceResult {
    let mut cur = state.clone();
    let mut results = Vec::with_capacity(steps.len());
    for step in steps {
        let r = eval_step(&cur, policies, step);
        cur = r.state.clone();
        results.push(r);
    }
    TraceResult {
        results,
        final_state: cur,
    }
}

pub fn spawn_subagent(
    parent: &SessionState,
    req: &SubagentRequest,
) -> (Decision, Option<SessionState>) {
    if !parent
        .principal
        .caps
        .contains(&crate::types::ActionKind::SubagentSpawn)
    {
        return (
            Decision::deny(
                DenyViolation::MissingCapability,
                None,
                Some("Parent principal lacks SubagentSpawn capability.".to_owned()),
            ),
            None,
        );
    }
    if parent.principal.depth >= parent.principal.max_depth {
        return (
            Decision::deny(
                DenyViolation::DelegationDepthExceeded,
                None,
                Some("Delegation depth limit reached.".to_owned()),
            ),
            None,
        );
    }
    let child_max_depth = parent.principal.max_depth.min(req.max_depth);
    if parent.principal.depth + 1 > child_max_depth {
        return (
            Decision::deny(
                DenyViolation::DelegationDepthExceeded,
                None,
                Some("Requested child max_depth is incompatible with parent depth.".to_owned()),
            ),
            None,
        );
    }
    let child_caps = req
        .requested_caps
        .iter()
        .copied()
        .filter(|c| parent.principal.caps.contains(c))
        .collect();
    let child_principal = Principal {
        id: req.id.clone(),
        origin_user: parent.principal.origin_user.clone(),
        depth: parent.principal.depth + 1,
        max_depth: child_max_depth,
        caps: child_caps,
    };
    (
        Decision::allow(),
        Some(SessionState {
            principal: child_principal,
            label: parent.label,
            approvals: Vec::new(),
            used_nonces: parent.used_nonces.clone(),
        }),
    )
}
