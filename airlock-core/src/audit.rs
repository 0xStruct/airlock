use serde::{Deserialize, Serialize};

use crate::eval::pre_eval;
use crate::lattice::{Conf, Integ, SecurityLabel};
use crate::types::{
    Action, ActionKind, ApprovalScope, ApprovalToken, DecisionKind, Policy, PolicyCond, Principal,
    Resource, ResourceKind, SessionState, ToolCall,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCounterexample {
    pub state: SessionState,
    pub call: ToolCall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditOutcome {
    Unsat,
    Sat(Box<AuditCounterexample>),
}

fn collect_prefixes_cond(cond: &PolicyCond, out: &mut Vec<String>) {
    match cond {
        PolicyCond::Always
        | PolicyCond::SessionConfAtLeast { .. }
        | PolicyCond::SessionIntegAtMost { .. } => {}
        PolicyCond::ResourcePrefix { prefix } => {
            if !out.contains(prefix) {
                out.push(prefix.clone());
            }
        }
        PolicyCond::And { lhs, rhs } | PolicyCond::Or { lhs, rhs } => {
            collect_prefixes_cond(lhs, out);
            collect_prefixes_cond(rhs, out);
        }
        PolicyCond::Not { inner } => collect_prefixes_cond(inner, out),
    }
}

fn collect_prefixes(policies: &[Policy]) -> Vec<String> {
    let mut out = Vec::new();
    for p in policies {
        collect_prefixes_cond(&p.cond, &mut out);
    }
    out
}

fn candidate_resource_ids(policies: &[Policy]) -> Vec<String> {
    let mut ids = collect_prefixes(policies);
    // A string has the same prefix matches as its longest matching policy prefix.
    // The empty string represents the class with no matching nonempty prefix.
    ids.push(String::new());
    ids
}

const ALL_CONFS: [Conf; 3] = [Conf::Public, Conf::Internal, Conf::Secret];
const ALL_INTEGS: [Integ; 3] = [Integ::Untrusted, Integ::Verified, Integ::Trusted];
const ALL_ACTIONS: [ActionKind; 8] = [
    ActionKind::FsRead,
    ActionKind::FsWrite,
    ActionKind::NetRequest,
    ActionKind::ShellExec,
    ActionKind::McpCall,
    ActionKind::SubagentSpawn,
    ActionKind::Declassify,
    ActionKind::Endorse,
];
const ALL_RESOURCES: [ResourceKind; 5] = [
    ResourceKind::FilePath,
    ResourceKind::Host,
    ResourceKind::McpTool,
    ResourceKind::Repo,
    ResourceKind::Command,
];

fn labels() -> impl Iterator<Item = SecurityLabel> {
    ALL_CONFS.into_iter().flat_map(|conf| {
        ALL_INTEGS
            .into_iter()
            .map(move |integ| SecurityLabel { conf, integ })
    })
}

fn approval_cases(declassification: bool) -> impl Iterator<Item = Option<ApprovalToken>> {
    [
        ApprovalScope::Both,
        ApprovalScope::Declassify,
        ApprovalScope::Endorse,
    ]
    .into_iter()
    .filter(move |scope| declassification || !scope.covers_declassify())
    .flat_map(|scope| {
        labels().map(move |target_label| {
            Some(ApprovalToken {
                nonce: "audit-token".to_owned(),
                action_hash: "audit-action".to_owned(),
                scope,
                target_label,
            })
        })
    })
    .chain(std::iter::once(None))
}

struct ProbeDomain {
    public_sink_from_secret: bool,
}

impl ProbeDomain {
    fn search(
        &self,
        resource_ids: Vec<String>,
        hits: impl Fn(&SessionState, &ToolCall) -> bool,
    ) -> AuditOutcome {
        // Missing capabilities, excessive delegation depth, and invalid nonces
        // deny under every policy. Within the allowing domain, identities and
        // source flags do not affect pre-evaluation.
        let mut state = SessionState {
            principal: Principal {
                id: "audit-agent".to_owned(),
                origin_user: "audit".to_owned(),
                depth: 0,
                max_depth: 0,
                caps: ALL_ACTIONS.to_vec(),
            },
            label: SecurityLabel::CLEAN,
            approvals: Vec::new(),
            used_nonces: Vec::new(),
        };
        let mut call = ToolCall {
            action: Action {
                kind: ActionKind::FsRead,
                name: String::new(),
            },
            resource: Resource {
                kind: ResourceKind::FilePath,
                id: String::new(),
                label: SecurityLabel::CLEAN,
            },
            action_hash: "audit-action".to_owned(),
            is_sink: true,
            is_source: false,
            approval_nonce: None,
        };
        let sink_flags: &[bool] = if self.public_sink_from_secret {
            &[true]
        } else {
            &[false, true]
        };

        let session_labels =
            labels().filter(|label| !self.public_sink_from_secret || label.conf == Conf::Secret);
        for session_label in session_labels {
            state.label = session_label;
            let resource_labels = labels()
                .filter(|label| !self.public_sink_from_secret || label.conf == Conf::Public);
            for resource_label in resource_labels {
                call.resource.label = resource_label;
                for action in ALL_ACTIONS {
                    call.action = Action {
                        kind: action,
                        name: format!("{action:?}"),
                    };
                    for kind in ALL_RESOURCES {
                        call.resource.kind = kind;
                        for resource_id in &resource_ids {
                            call.resource.id.clone_from(resource_id);
                            for &is_sink in sink_flags {
                                call.is_sink = is_sink;
                                for approval in approval_cases(!self.public_sink_from_secret) {
                                    state.approvals.clear();
                                    call.approval_nonce =
                                        approval.as_ref().map(|tok| tok.nonce.clone());
                                    state.approvals.extend(approval);
                                    if hits(&state, &call) {
                                        return AuditOutcome::Sat(Box::new(AuditCounterexample {
                                            state,
                                            call,
                                        }));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        AuditOutcome::Unsat
    }
}

fn allows(state: &SessionState, call: &ToolCall, policies: &[Policy]) -> bool {
    pre_eval(state, policies, call).0.kind == DecisionKind::Allow
}

/// Checks whether a modeled Secret session can write to a Public sink without declassification.
pub fn audit_exfil(policies: &[Policy]) -> AuditOutcome {
    ProbeDomain {
        public_sink_from_secret: true,
    }
    .search(candidate_resource_ids(policies), |state, call| {
        allows(state, call, policies)
    })
}

/// Checks direct Allow inclusion for two policy sets over the modeled single-call domain.
pub fn audit_implies(old_pol: &[Policy], new_pol: &[Policy]) -> AuditOutcome {
    let all_policies = [old_pol, new_pol].concat();
    ProbeDomain {
        public_sink_from_secret: false,
    }
    .search(candidate_resource_ids(&all_policies), |state, call| {
        allows(state, call, new_pol) && !allows(state, call, old_pol)
    })
}

/// Checks whether two policy sets can directly allow the same modeled call.
pub fn audit_disjoint(p1: &[Policy], p2: &[Policy]) -> AuditOutcome {
    let all_policies = [p1, p2].concat();
    ProbeDomain {
        public_sink_from_secret: false,
    }
    .search(candidate_resource_ids(&all_policies), |state, call| {
        allows(state, call, p1) && allows(state, call, p2)
    })
}
