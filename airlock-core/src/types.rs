use serde::{Deserialize, Serialize};

use crate::lattice::{Conf, Integ, SecurityLabel};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionKind {
    FsRead,
    FsWrite,
    NetRequest,
    ShellExec,
    McpCall,
    SubagentSpawn,
    Declassify,
    Endorse,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Action {
    pub kind: ActionKind,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceKind {
    FilePath,
    Host,
    McpTool,
    Repo,
    Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Resource {
    pub kind: ResourceKind,
    pub id: String,
    pub label: SecurityLabel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub origin_user: String,
    pub depth: u64,
    pub max_depth: u64,
    pub caps: Vec<ActionKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ApprovalScope {
    Declassify,
    Endorse,
    Both,
}

impl ApprovalScope {
    pub fn covers_declassify(self) -> bool {
        matches!(self, Self::Declassify | Self::Both)
    }

    pub fn covers_endorse(self) -> bool {
        matches!(self, Self::Endorse | Self::Both)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalToken {
    pub nonce: String,
    pub action_hash: String,
    pub scope: ApprovalScope,
    pub target_label: SecurityLabel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    pub principal: Principal,
    pub label: SecurityLabel,
    pub approvals: Vec<ApprovalToken>,
    pub used_nonces: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Effect {
    Permit,
    Forbid,
    RequireApproval,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum PolicyCond {
    Always,
    SessionConfAtLeast {
        conf: Conf,
    },
    SessionIntegAtMost {
        integ: Integ,
    },
    ResourcePrefix {
        prefix: String,
    },
    And {
        lhs: Box<PolicyCond>,
        rhs: Box<PolicyCond>,
    },
    Or {
        lhs: Box<PolicyCond>,
        rhs: Box<PolicyCond>,
    },
    Not {
        inner: Box<PolicyCond>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub effect: Effect,
    pub action_kinds: Vec<ActionKind>,
    pub resource_kinds: Vec<ResourceKind>,
    pub cond: PolicyCond,
}

pub type PolicySet = Vec<Policy>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub action: Action,
    pub resource: Resource,
    pub action_hash: String,
    pub is_sink: bool,
    pub is_source: bool,
    #[serde(default)]
    pub approval_nonce: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultMeta {
    pub label: SecurityLabel,
    pub contains_secret: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DenyViolation {
    MissingCapability,
    ExplicitForbid,
    DefaultDeny,
    ConfidentialityExfiltration,
    IntegrityViolation,
    DelegationDepthExceeded,
    InvalidApprovalToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DecisionKind {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub kind: DecisionKind,
    pub rule_id: Option<String>,
    pub violation: Option<DenyViolation>,
    pub remediation: Option<String>,
}

impl Decision {
    pub fn allow() -> Self {
        Self {
            kind: DecisionKind::Allow,
            rule_id: None,
            violation: None,
            remediation: None,
        }
    }

    pub fn deny(
        violation: DenyViolation,
        rule_id: Option<String>,
        remediation: Option<String>,
    ) -> Self {
        Self {
            kind: DecisionKind::Deny,
            rule_id,
            violation: Some(violation),
            remediation,
        }
    }

    pub fn require_approval(rule_id: Option<String>, remediation: Option<String>) -> Self {
        Self {
            kind: DecisionKind::RequireApproval,
            rule_id,
            violation: None,
            remediation,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OutputAction {
    PassThrough,
    RedactSecrets,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOp {
    pub call: ToolCall,
    pub consumed_nonce: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub call: ToolCall,
    pub result: ResultMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    pub decision: Decision,
    pub output_action: OutputAction,
    pub state: SessionState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceResult {
    pub results: Vec<StepResult>,
    pub final_state: SessionState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentRequest {
    pub id: String,
    pub max_depth: u64,
    pub requested_caps: Vec<ActionKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleTraceRequest {
    pub state: SessionState,
    pub policies: PolicySet,
    pub steps: Vec<TraceStep>,
}
