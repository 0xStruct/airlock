import Airlock.Spec.Lattice

/-!
# Core Domain Types for Airlock

Defines principals (with OWASP ASI03 bounded delegation depth and capabilities),
actions, resources, policies, single-use approval tokens, session states, and
two-phase evaluation structures matching `schema/ir.json`.
-/

namespace Airlock

inductive ActionKind where
  | FsRead
  | FsWrite
  | NetRequest
  | ShellExec
  | McpCall
  | SubagentSpawn
  | Declassify
  | Endorse
  deriving Repr, BEq, DecidableEq

instance : LawfulBEq ActionKind where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

structure Action where
  kind : ActionKind
  name : String
  deriving Repr, BEq, DecidableEq

inductive ResourceKind where
  | FilePath
  | Host
  | McpTool
  | Repo
  | Command
  deriving Repr, BEq, DecidableEq

structure Resource where
  kind : ResourceKind
  id : String
  label : SecurityLabel
  deriving Repr, BEq, DecidableEq

structure Principal where
  id : String
  originUser : String
  depth : Nat
  maxDepth : Nat
  caps : List ActionKind
  deriving Repr, BEq, DecidableEq

inductive ApprovalScope where
  | Declassify
  | Endorse
  | Both
  deriving Repr, BEq, DecidableEq

namespace ApprovalScope

def coversDeclassify : ApprovalScope → Bool
  | .Declassify => true
  | .Both => true
  | .Endorse => false

def coversEndorse : ApprovalScope → Bool
  | .Endorse => true
  | .Both => true
  | .Declassify => false

end ApprovalScope

structure ApprovalToken where
  nonce : String
  actionHash : String
  scope : ApprovalScope
  targetLabel : SecurityLabel
  deriving Repr, BEq, DecidableEq

structure SessionState where
  principal : Principal
  label : SecurityLabel
  approvals : List ApprovalToken
  usedNonces : List String
  deriving Repr, BEq, DecidableEq

inductive Effect where
  | Permit
  | Forbid
  | RequireApproval
  deriving Repr, BEq, DecidableEq

instance : LawfulBEq Effect where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

inductive PolicyCond where
  | Always
  | SessionConfAtLeast (conf : Conf)
  | SessionIntegAtMost (integ : Integ)
  | ResourcePrefix (prefixStr : String)
  | And (lhs rhs : PolicyCond)
  | Or (lhs rhs : PolicyCond)
  | Not (inner : PolicyCond)
  deriving Repr, BEq, DecidableEq

structure Policy where
  id : String
  effect : Effect
  actionKinds : List ActionKind
  resourceKinds : List ResourceKind
  cond : PolicyCond
  deriving Repr, BEq, DecidableEq

abbrev PolicySet := List Policy

structure ToolCall where
  action : Action
  resource : Resource
  actionHash : String
  isSink : Bool
  isSource : Bool
  approvalNonce : Option String := none
  deriving Repr, BEq, DecidableEq

structure ResultMeta where
  label : SecurityLabel
  containsSecret : Bool
  deriving Repr, BEq, DecidableEq

inductive DenyViolation where
  | MissingCapability
  | ExplicitForbid
  | DefaultDeny
  | ConfidentialityExfiltration
  | IntegrityViolation
  | DelegationDepthExceeded
  | InvalidApprovalToken
  deriving Repr, BEq, DecidableEq

inductive DecisionKind where
  | Allow
  | Deny
  | RequireApproval
  deriving Repr, BEq, DecidableEq

instance : LawfulBEq DecisionKind where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

structure Decision where
  kind : DecisionKind
  ruleId : Option String := none
  violation : Option DenyViolation := none
  remediation : Option String := none
  deriving Repr, BEq, DecidableEq

namespace Decision

def allow : Decision :=
  { kind := .Allow }

def deny (v : DenyViolation) (ruleId : Option String := none)
    (remediation : Option String := none) : Decision :=
  { kind := .Deny, ruleId := ruleId, violation := some v, remediation := remediation }

def requireApproval (ruleId : Option String := none)
    (remediation : Option String := none) : Decision :=
  { kind := .RequireApproval, ruleId := ruleId, remediation := remediation }

end Decision

inductive OutputAction where
  | PassThrough
  | RedactSecrets
  deriving Repr, BEq, DecidableEq

structure PendingOp where
  call : ToolCall
  consumedNonce : Option String
  deriving Repr, BEq, DecidableEq

structure TraceStep where
  call : ToolCall
  result : ResultMeta
  deriving Repr, BEq, DecidableEq

structure StepResult where
  decision : Decision
  outputAction : OutputAction
  state : SessionState
  deriving Repr, BEq, DecidableEq

structure TraceResult where
  results : List StepResult
  finalState : SessionState
  deriving Repr, BEq, DecidableEq

structure SubagentRequest where
  id : String
  maxDepth : Nat
  requestedCaps : List ActionKind
  deriving Repr, BEq, DecidableEq

end Airlock
