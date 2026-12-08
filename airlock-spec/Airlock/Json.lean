import Lean.Data.Json
import Airlock.Spec.Eval

/-!
# Canonical JSON IR Serialization (`schema/ir.json`)

Implements `Lean.ToJson` and `Lean.FromJson` for the Airlock IR used by
`airlock-oracle` and `airlock-diff`.
-/

namespace Airlock

open Lean

private def getOptField? [FromJson α] (j : Json) (field : String) : Except String (Option α) := do
  match j.getObjVal? field with
  | .error _ => pure none
  | .ok Json.null => pure none
  | .ok v => some <$> fromJson? v

instance : ToJson Conf where
  toJson
    | .Public => Json.str "Public"
    | .Internal => Json.str "Internal"
    | .Secret => Json.str "Secret"

instance : FromJson Conf where
  fromJson? j := do
    match (← j.getStr?) with
    | "Public" => pure .Public
    | "Internal" => pure .Internal
    | "Secret" => pure .Secret
    | s => throw s!"unknown Conf: {s}"

instance : ToJson Integ where
  toJson
    | .Untrusted => Json.str "Untrusted"
    | .Verified => Json.str "Verified"
    | .Trusted => Json.str "Trusted"

instance : FromJson Integ where
  fromJson? j := do
    match (← j.getStr?) with
    | "Untrusted" => pure .Untrusted
    | "Verified" => pure .Verified
    | "Trusted" => pure .Trusted
    | s => throw s!"unknown Integ: {s}"

instance : ToJson SecurityLabel where
  toJson l := Json.mkObj [("conf", toJson l.conf), ("integ", toJson l.integ)]

instance : FromJson SecurityLabel where
  fromJson? j := do
    let conf ← j.getObjValAs? Conf "conf"
    let integ ← j.getObjValAs? Integ "integ"
    pure { conf, integ }

instance : ToJson ActionKind where
  toJson
    | .FsRead => Json.str "FsRead"
    | .FsWrite => Json.str "FsWrite"
    | .NetRequest => Json.str "NetRequest"
    | .ShellExec => Json.str "ShellExec"
    | .McpCall => Json.str "McpCall"
    | .SubagentSpawn => Json.str "SubagentSpawn"
    | .Declassify => Json.str "Declassify"
    | .Endorse => Json.str "Endorse"

instance : FromJson ActionKind where
  fromJson? j := do
    match (← j.getStr?) with
    | "FsRead" => pure .FsRead
    | "FsWrite" => pure .FsWrite
    | "NetRequest" => pure .NetRequest
    | "ShellExec" => pure .ShellExec
    | "McpCall" => pure .McpCall
    | "SubagentSpawn" => pure .SubagentSpawn
    | "Declassify" => pure .Declassify
    | "Endorse" => pure .Endorse
    | s => throw s!"unknown ActionKind: {s}"

instance : ToJson Action where
  toJson a := Json.mkObj [("kind", toJson a.kind), ("name", toJson a.name)]

instance : FromJson Action where
  fromJson? j := do
    let kind ← j.getObjValAs? ActionKind "kind"
    let name ← j.getObjValAs? String "name"
    pure { kind, name }

instance : ToJson ResourceKind where
  toJson
    | .FilePath => Json.str "FilePath"
    | .Host => Json.str "Host"
    | .McpTool => Json.str "McpTool"
    | .Repo => Json.str "Repo"
    | .Command => Json.str "Command"

instance : FromJson ResourceKind where
  fromJson? j := do
    match (← j.getStr?) with
    | "FilePath" => pure .FilePath
    | "Host" => pure .Host
    | "McpTool" => pure .McpTool
    | "Repo" => pure .Repo
    | "Command" => pure .Command
    | s => throw s!"unknown ResourceKind: {s}"

instance : ToJson Resource where
  toJson r := Json.mkObj
    [("kind", toJson r.kind), ("id", toJson r.id), ("label", toJson r.label)]

instance : FromJson Resource where
  fromJson? j := do
    let kind ← j.getObjValAs? ResourceKind "kind"
    let id ← j.getObjValAs? String "id"
    let label ← j.getObjValAs? SecurityLabel "label"
    pure { kind, id, label }

instance : ToJson Principal where
  toJson p := Json.mkObj
    [ ("id", toJson p.id)
    , ("origin_user", toJson p.originUser)
    , ("depth", toJson p.depth)
    , ("max_depth", toJson p.maxDepth)
    , ("caps", toJson p.caps)
    ]

instance : FromJson Principal where
  fromJson? j := do
    let id ← j.getObjValAs? String "id"
    let originUser ← j.getObjValAs? String "origin_user"
    let depth ← j.getObjValAs? Nat "depth"
    let maxDepth ← j.getObjValAs? Nat "max_depth"
    let caps ← j.getObjValAs? (List ActionKind) "caps"
    pure { id, originUser, depth, maxDepth, caps }

instance : ToJson ApprovalScope where
  toJson
    | .Declassify => Json.str "Declassify"
    | .Endorse => Json.str "Endorse"
    | .Both => Json.str "Both"

instance : FromJson ApprovalScope where
  fromJson? j := do
    match (← j.getStr?) with
    | "Declassify" => pure .Declassify
    | "Endorse" => pure .Endorse
    | "Both" => pure .Both
    | s => throw s!"unknown ApprovalScope: {s}"

instance : ToJson ApprovalToken where
  toJson t := Json.mkObj
    [ ("nonce", toJson t.nonce)
    , ("action_hash", toJson t.actionHash)
    , ("scope", toJson t.scope)
    , ("target_label", toJson t.targetLabel)
    ]

instance : FromJson ApprovalToken where
  fromJson? j := do
    let nonce ← j.getObjValAs? String "nonce"
    let actionHash ← j.getObjValAs? String "action_hash"
    let scope ← j.getObjValAs? ApprovalScope "scope"
    let targetLabel ← j.getObjValAs? SecurityLabel "target_label"
    pure { nonce, actionHash, scope, targetLabel }

instance : ToJson SessionState where
  toJson s := Json.mkObj
    [ ("principal", toJson s.principal)
    , ("label", toJson s.label)
    , ("approvals", toJson s.approvals)
    , ("used_nonces", toJson s.usedNonces)
    ]

instance : FromJson SessionState where
  fromJson? j := do
    let principal ← j.getObjValAs? Principal "principal"
    let label ← j.getObjValAs? SecurityLabel "label"
    let approvals ← j.getObjValAs? (List ApprovalToken) "approvals"
    let usedNonces ← j.getObjValAs? (List String) "used_nonces"
    pure { principal, label, approvals, usedNonces }

instance : ToJson Effect where
  toJson
    | .Permit => Json.str "Permit"
    | .Forbid => Json.str "Forbid"
    | .RequireApproval => Json.str "RequireApproval"

instance : FromJson Effect where
  fromJson? j := do
    match (← j.getStr?) with
    | "Permit" => pure .Permit
    | "Forbid" => pure .Forbid
    | "RequireApproval" => pure .RequireApproval
    | s => throw s!"unknown Effect: {s}"

partial def policyCondToJson : PolicyCond → Json
  | .Always => Json.mkObj [("kind", Json.str "Always")]
  | .SessionConfAtLeast c => Json.mkObj [("kind", Json.str "SessionConfAtLeast"), ("conf", toJson c)]
  | .SessionIntegAtMost i => Json.mkObj [("kind", Json.str "SessionIntegAtMost"), ("integ", toJson i)]
  | .ResourcePrefix p => Json.mkObj [("kind", Json.str "ResourcePrefix"), ("prefix", Json.str p)]
  | .And l r => Json.mkObj [("kind", Json.str "And"), ("lhs", policyCondToJson l), ("rhs", policyCondToJson r)]
  | .Or l r => Json.mkObj [("kind", Json.str "Or"), ("lhs", policyCondToJson l), ("rhs", policyCondToJson r)]
  | .Not inner => Json.mkObj [("kind", Json.str "Not"), ("inner", policyCondToJson inner)]

partial def policyCondFromJson (j : Json) : Except String PolicyCond := do
  match (← j.getObjValAs? String "kind") with
  | "Always" => pure .Always
  | "SessionConfAtLeast" => .SessionConfAtLeast <$> j.getObjValAs? Conf "conf"
  | "SessionIntegAtMost" => .SessionIntegAtMost <$> j.getObjValAs? Integ "integ"
  | "ResourcePrefix" => .ResourcePrefix <$> j.getObjValAs? String "prefix"
  | "And" => do
      let lhs ← policyCondFromJson (← j.getObjVal? "lhs")
      let rhs ← policyCondFromJson (← j.getObjVal? "rhs")
      pure (.And lhs rhs)
  | "Or" => do
      let lhs ← policyCondFromJson (← j.getObjVal? "lhs")
      let rhs ← policyCondFromJson (← j.getObjVal? "rhs")
      pure (.Or lhs rhs)
  | "Not" => do
      let inner ← policyCondFromJson (← j.getObjVal? "inner")
      pure (.Not inner)
  | s => throw s!"unknown PolicyCond kind: {s}"

instance : ToJson PolicyCond where
  toJson := policyCondToJson

instance : FromJson PolicyCond where
  fromJson? := policyCondFromJson

instance : ToJson Policy where
  toJson p := Json.mkObj
    [ ("id", toJson p.id)
    , ("effect", toJson p.effect)
    , ("action_kinds", toJson p.actionKinds)
    , ("resource_kinds", toJson p.resourceKinds)
    , ("cond", toJson p.cond)
    ]

instance : FromJson Policy where
  fromJson? j := do
    let id ← j.getObjValAs? String "id"
    let effect ← j.getObjValAs? Effect "effect"
    let actionKinds ← j.getObjValAs? (List ActionKind) "action_kinds"
    let resourceKinds ← j.getObjValAs? (List ResourceKind) "resource_kinds"
    let cond ← j.getObjValAs? PolicyCond "cond"
    pure { id, effect, actionKinds, resourceKinds, cond }

instance : ToJson ToolCall where
  toJson c := Json.mkObj
    [ ("action", toJson c.action)
    , ("resource", toJson c.resource)
    , ("action_hash", toJson c.actionHash)
    , ("is_sink", toJson c.isSink)
    , ("is_source", toJson c.isSource)
    , ("approval_nonce", match c.approvalNonce with | none => Json.null | some n => Json.str n)
    ]

instance : FromJson ToolCall where
  fromJson? j := do
    let action ← j.getObjValAs? Action "action"
    let resource ← j.getObjValAs? Resource "resource"
    let actionHash ← j.getObjValAs? String "action_hash"
    let isSink ← j.getObjValAs? Bool "is_sink"
    let isSource ← j.getObjValAs? Bool "is_source"
    let approvalNonce ← getOptField? j "approval_nonce"
    pure { action, resource, actionHash, isSink, isSource, approvalNonce }

instance : ToJson ResultMeta where
  toJson r := Json.mkObj
    [("label", toJson r.label), ("contains_secret", toJson r.containsSecret)]

instance : FromJson ResultMeta where
  fromJson? j := do
    let label ← j.getObjValAs? SecurityLabel "label"
    let containsSecret ← j.getObjValAs? Bool "contains_secret"
    pure { label, containsSecret }

instance : ToJson DenyViolation where
  toJson
    | .MissingCapability => Json.str "MissingCapability"
    | .ExplicitForbid => Json.str "ExplicitForbid"
    | .DefaultDeny => Json.str "DefaultDeny"
    | .ConfidentialityExfiltration => Json.str "ConfidentialityExfiltration"
    | .IntegrityViolation => Json.str "IntegrityViolation"
    | .DelegationDepthExceeded => Json.str "DelegationDepthExceeded"
    | .InvalidApprovalToken => Json.str "InvalidApprovalToken"

instance : ToJson DecisionKind where
  toJson
    | .Allow => Json.str "Allow"
    | .Deny => Json.str "Deny"
    | .RequireApproval => Json.str "RequireApproval"

instance : ToJson Decision where
  toJson d := Json.mkObj
    [ ("kind", toJson d.kind)
    , ("rule_id", match d.ruleId with | none => Json.null | some s => Json.str s)
    , ("violation", match d.violation with | none => Json.null | some v => toJson v)
    , ("remediation", match d.remediation with | none => Json.null | some s => Json.str s)
    ]

instance : ToJson OutputAction where
  toJson
    | .PassThrough => Json.str "PassThrough"
    | .RedactSecrets => Json.str "RedactSecrets"

instance : FromJson TraceStep where
  fromJson? j := do
    let call ← j.getObjValAs? ToolCall "call"
    let result ← j.getObjValAs? ResultMeta "result"
    pure { call, result }

instance : ToJson StepResult where
  toJson r := Json.mkObj
    [ ("decision", toJson r.decision)
    , ("output_action", toJson r.outputAction)
    , ("state", toJson r.state)
    ]

instance : ToJson TraceResult where
  toJson r := Json.mkObj
    [ ("results", toJson r.results)
    , ("final_state", toJson r.finalState)
    ]

structure OracleTraceRequest where
  state : SessionState
  policies : PolicySet
  steps : List TraceStep
  deriving Repr

instance : FromJson OracleTraceRequest where
  fromJson? j := do
    let state ← j.getObjValAs? SessionState "state"
    let policies ← j.getObjValAs? PolicySet "policies"
    let steps ← j.getObjValAs? (List TraceStep) "steps"
    pure { state, policies, steps }

instance : FromJson SubagentRequest where
  fromJson? j := do
    let id ← j.getObjValAs? String "id"
    let maxDepth ← j.getObjValAs? Nat "max_depth"
    let requestedCaps ← j.getObjValAs? (List ActionKind) "requested_caps"
    pure { id, maxDepth, requestedCaps }

structure OracleSpawnRequest where
  state : SessionState
  req : SubagentRequest
  deriving Repr

instance : FromJson OracleSpawnRequest where
  fromJson? j := do
    let state ← j.getObjValAs? SessionState "state"
    let req ← j.getObjValAs? SubagentRequest "req"
    pure { state, req }

structure OracleSpawnResponse where
  decision : Decision
  child : Option SessionState
  deriving Repr

instance : ToJson OracleSpawnResponse where
  toJson r := Json.mkObj
    [ ("decision", toJson r.decision)
    , ("child", match r.child with | none => Json.null | some c => toJson c)
    ]

structure OracleValidateResponse where
  valid : Bool
  errorCount : Nat
  deriving Repr

instance : ToJson OracleValidateResponse where
  toJson r := Json.mkObj
    [ ("valid", toJson r.valid)
    , ("error_count", toJson r.errorCount)
    ]

end Airlock
