import Airlock.Spec.Types

/-!
# Two-Phase Executable Evaluator & Delegation Semantics

Implements:
- `preEval`: capability check, forbid-always-wins policy evaluation, approval
  token validation, and 2D IFC sink checks.
- `postEval`: single-use nonce consumption, source taint propagation, and
  secret-redaction output decisions.
- `evalStep` / `evalTrace`: full trace semantics.
- `spawnSubagent`: capability attenuation and bounded delegation depth.
-/

namespace Airlock

def evalCond (state : SessionState) (res : Resource) : PolicyCond → Bool
  | .Always => true
  | .SessionConfAtLeast c => Conf.leq c state.label.conf
  | .SessionIntegAtMost i => Integ.leq state.label.integ i
  | .ResourcePrefix p => res.id.startsWith p
  | .And lhs rhs => evalCond state res lhs && evalCond state res rhs
  | .Or lhs rhs => evalCond state res lhs || evalCond state res rhs
  | .Not inner => !evalCond state res inner

def policyMatches (state : SessionState) (call : ToolCall) (p : Policy) : Bool :=
  p.actionKinds.contains call.action.kind &&
  p.resourceKinds.contains call.resource.kind &&
  evalCond state call.resource p.cond

def findFirstMatching (state : SessionState) (call : ToolCall) (eff : Effect)
    (policies : PolicySet) : Option Policy :=
  policies.find? fun p => p.effect == eff && policyMatches state call p

/-- Looks up an unused, action-hash-bound approval token matching `call.approvalNonce`. -/
def findMatchingApproval (state : SessionState) (call : ToolCall) : Option ApprovalToken :=
  match call.approvalNonce with
  | none => none
  | some nonce =>
      if state.usedNonces.contains nonce then
        none
      else
        state.approvals.find? fun tok =>
          tok.nonce == nonce && tok.actionHash == call.actionHash

/-- Returns `true` if either no approval nonce was supplied or a valid matching token exists. -/
def isTokenValid (state : SessionState) (call : ToolCall) : Bool :=
  match call.approvalNonce with
  | none => true
  | some _ => (findMatchingApproval state call).isSome

/-- Effective session label for a sink check when an optional scoped approval token is presented. -/
def effectiveLabelForSink (state : SessionState) (tok? : Option ApprovalToken) : SecurityLabel :=
  match tok? with
  | none => state.label
  | some tok =>
      { conf :=
          if tok.scope.coversDeclassify then
            Conf.meet state.label.conf tok.targetLabel.conf
          else
            state.label.conf
        integ :=
          if tok.scope.coversEndorse then
            Integ.join state.label.integ tok.targetLabel.integ
          else
            state.label.integ }

/-- Evaluates non-forbid policy rules (`RequireApproval` and `Permit`) under deny-by-default. -/
def evalPolicyDecision (policies : PolicySet) (state : SessionState) (call : ToolCall)
    (hasToken : Bool) : Decision :=
  match findFirstMatching state call .Permit policies,
        findFirstMatching state call .RequireApproval policies with
  | _, some reqPol =>
      if hasToken then Decision.allow
      else Decision.requireApproval (some reqPol.id)
        (some s!"Policy '{reqPol.id}' requires explicit human approval.")
  | some _, none => Decision.allow
  | none, none =>
      Decision.deny .DefaultDeny none
        (some "No matching permit policy found (deny-by-default).")

/-- Evaluates 2D IFC sink checks after policy authorization succeeds. -/
def evalSinkCheck (state : SessionState) (call : ToolCall) (tok? : Option ApprovalToken) :
    Decision × Option PendingOp :=
  if call.isSink then
    let eff := effectiveLabelForSink state tok?
    if !SecurityLabel.confAllowsSink eff call.resource.label then
      (Decision.deny .ConfidentialityExfiltration none
        (some "Session confidentiality exceeds sink clearance; explicit declassification required."), none)
    else if !SecurityLabel.integAllowsSink eff call.resource.label then
      (Decision.deny .IntegrityViolation none
        (some "Session integrity is below sink requirement; explicit endorsement required."), none)
    else
      (Decision.allow, some { call := call, consumedNonce := tok?.map (·.nonce) })
  else
    (Decision.allow, some { call := call, consumedNonce := tok?.map (·.nonce) })

/-- Phase 1 of tool execution: authorization + sink IFC checks prior to side effects. -/
def preEval (state : SessionState) (policies : PolicySet) (call : ToolCall) :
    Decision × Option PendingOp :=
  if state.principal.depth > state.principal.maxDepth then
    (Decision.deny .DelegationDepthExceeded none
      (some "Principal delegation depth exceeds max_depth."), none)
  else if !state.principal.caps.contains call.action.kind then
    (Decision.deny .MissingCapability none
      (some "Principal lacks the required capability for this action."), none)
  else
    match findFirstMatching state call .Forbid policies with
    | some forbidPol =>
        (Decision.deny .ExplicitForbid (some forbidPol.id)
          (some s!"Blocked by forbid policy '{forbidPol.id}'."), none)
    | none =>
        if !isTokenValid state call then
          (Decision.deny .InvalidApprovalToken none
            (some "Approval token is missing, replayed, or bound to a different action hash."), none)
        else
          let tok? := findMatchingApproval state call
          let polDec := evalPolicyDecision policies state call tok?.isSome
          if polDec.kind != .Allow then
            (polDec, none)
          else
            evalSinkCheck state call tok?

/-- Phase 2 of tool execution: consume single-use token, propagate result taint, decide redaction. -/
def postEval (state : SessionState) (pending : PendingOp) (res : ResultMeta) :
    OutputAction × SessionState :=
  let (nextApprovals, nextUsed) :=
    match pending.consumedNonce with
    | none => (state.approvals, state.usedNonces)
    | some nonce =>
        (state.approvals.filter (fun t => t.nonce != nonce), nonce :: state.usedNonces)
  let baseLabel :=
    if pending.call.isSource then
      SecurityLabel.taintCombine state.label res.label
    else
      state.label
  let finalLabel :=
    if res.containsSecret then
      { baseLabel with conf := Conf.join baseLabel.conf .Secret }
    else
      baseLabel
  let outAction :=
    if res.containsSecret then OutputAction.RedactSecrets else OutputAction.PassThrough
  (outAction,
    { state with
      label := finalLabel
      approvals := nextApprovals
      usedNonces := nextUsed })

/-- Executes one full two-phase step. Denied or approval-pending steps leave state unchanged. -/
def evalStep (state : SessionState) (policies : PolicySet) (step : TraceStep) : StepResult :=
  match preEval state policies step.call with
  | (dec, some pending) =>
      let (outAct, nextState) := postEval state pending step.result
      { decision := dec, outputAction := outAct, state := nextState }
  | (dec, none) =>
      { decision := dec, outputAction := .PassThrough, state := state }

/-- Evaluates a sequence of tool-call steps, threading `SessionState` through each step. -/
def evalTrace (state : SessionState) (policies : PolicySet) (steps : List TraceStep) :
    TraceResult :=
  let rec go (st : SessionState) (acc : List StepResult) : List TraceStep → TraceResult
    | [] => { results := acc.reverse, finalState := st }
    | step :: rest =>
        let r := evalStep st policies step
        go r.state (r :: acc) rest
  go state [] steps

/-- Spawns an attenuated subagent with bounded delegation depth and inherited taint. -/
def spawnSubagent (parent : SessionState) (req : SubagentRequest) :
    Decision × Option SessionState :=
  if !parent.principal.caps.contains .SubagentSpawn then
    (Decision.deny .MissingCapability none
      (some "Parent principal lacks SubagentSpawn capability."), none)
  else if parent.principal.depth ≥ parent.principal.maxDepth then
    (Decision.deny .DelegationDepthExceeded none
      (some "Delegation depth limit reached."), none)
  else
    let childMaxDepth := min parent.principal.maxDepth req.maxDepth
    if parent.principal.depth + 1 > childMaxDepth then
      (Decision.deny .DelegationDepthExceeded none
        (some "Requested child max_depth is incompatible with parent depth."), none)
    else
      let childCaps := req.requestedCaps.filter (fun c => parent.principal.caps.contains c)
      let childPrincipal : Principal :=
        { id := req.id
          originUser := parent.principal.originUser
          depth := parent.principal.depth + 1
          maxDepth := childMaxDepth
          caps := childCaps }
      let childState : SessionState :=
        { principal := childPrincipal
          label := parent.label
          approvals := []
          usedNonces := parent.usedNonces }
      (Decision.allow, some childState)

end Airlock
