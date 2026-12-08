import Airlock.SymCC.Encoder
import Airlock.Thm.NonInterference

/-!
# Soundness of Symbolic Compiler (`Airlock.Thm.SymCC`)

Models the semantic evaluation of the SMT-LIB2 encoding over a concrete
`(state, call)` pair and proves:
1. `symCond_sound`: `evalCond` matches `evalSymCond` on the canonical environment.
2. `symExfilCheck_unsat`: No concrete `(state, call)` with `state.label.conf = .Secret`,
   no `Declassify` token, `call.isSink = true`, and `call.resource.label.conf = .Public`
   can ever satisfy the encoded symbolic authorization predicate.
-/

namespace Airlock.SymCC

structure SymEnv where
  sConf : Nat
  sInteg : Nat
  effConf : Nat
  effInteg : Nat
  resConf : Nat
  resInteg : Nat
  actKind : Nat
  resKind : Nat
  hasCap : Bool
  hasTok : Bool
  hasDeclassify : Bool
  isSink : Bool
  depthOk : Bool
  prefixMatch : String → Bool

def mkSymEnv (state : SessionState) (call : ToolCall) : SymEnv :=
  let tok? := findMatchingApproval state call
  let eff := effectiveLabelForSink state tok?
  let hasDecl :=
    match tok? with
    | some t => t.scope.coversDeclassify
    | none => false
  { sConf := state.label.conf.toNat
    sInteg := state.label.integ.toNat
    effConf := eff.conf.toNat
    effInteg := eff.integ.toNat
    resConf := call.resource.label.conf.toNat
    resInteg := call.resource.label.integ.toNat
    actKind := actionKindCode call.action.kind
    resKind := resourceKindCode call.resource.kind
    hasCap := state.principal.caps.contains call.action.kind
    hasTok := tok?.isSome
    hasDeclassify := hasDecl
    isSink := call.isSink
    depthOk := state.principal.depth ≤ state.principal.maxDepth
    prefixMatch := fun p => call.resource.id.startsWith p }

def evalSymCond (env : SymEnv) : PolicyCond → Bool
  | .Always => true
  | .SessionConfAtLeast c => decide (c.toNat ≤ env.sConf)
  | .SessionIntegAtMost i => decide (env.sInteg ≤ i.toNat)
  | .ResourcePrefix p => env.prefixMatch p
  | .And l r => evalSymCond env l && evalSymCond env r
  | .Or l r => evalSymCond env l || evalSymCond env r
  | .Not inner => !evalSymCond env inner

theorem symCond_sound (state : SessionState) (call : ToolCall) (c : PolicyCond) :
    evalCond state call.resource c = evalSymCond (mkSymEnv state call) c := by
  induction c with
  | Always => rfl
  | SessionConfAtLeast cf => rfl
  | SessionIntegAtMost ig => rfl
  | ResourcePrefix p => rfl
  | And l r ihl ihr => simp [evalCond, evalSymCond, ihl, ihr]
  | Or l r ihl ihr => simp [evalCond, evalSymCond, ihl, ihr]
  | Not inner ih => simp [evalCond, evalSymCond, ih]

def evalSymAllows (env : SymEnv) (policies : PolicySet) : Bool :=
  let noForbid := (policies.filter (·.effect == .Forbid)).all fun p =>
    !(p.actionKinds.any (fun a => actionKindCode a == env.actKind) &&
      p.resourceKinds.any (fun r => resourceKindCode r == env.resKind) &&
      evalSymCond env p.cond)
  let anyReq := (policies.filter (·.effect == .RequireApproval)).any fun p =>
    p.actionKinds.any (fun a => actionKindCode a == env.actKind) &&
    p.resourceKinds.any (fun r => resourceKindCode r == env.resKind) &&
    evalSymCond env p.cond
  let anyPermit := (policies.filter (·.effect == .Permit)).any fun p =>
    p.actionKinds.any (fun a => actionKindCode a == env.actKind) &&
    p.resourceKinds.any (fun r => resourceKindCode r == env.resKind) &&
    evalSymCond env p.cond
  let polOk := noForbid && (if anyReq then env.hasTok else anyPermit)
  let sinkOk := if env.isSink then decide (env.effConf ≤ env.resConf) && decide (env.resInteg ≤ env.effInteg) else true
  env.depthOk && env.hasCap && polOk && sinkOk

theorem symExfilCheck_sound_unsat (state : SessionState) (policies : PolicySet) (call : ToolCall)
    (hsecret : state.label.conf = .Secret)
    (hnoDecl : ∀ tok ∈ state.approvals, tok.scope.coversDeclassify = false)
    (hsink : call.isSink = true)
    (hpub : call.resource.label.conf = .Public) :
    evalSymAllows (mkSymEnv state call) policies = false := by
  have heff : (effectiveLabelForSink state (findMatchingApproval state call)).conf = .Secret := by
    rw [effectiveLabel_conf_unchanged_without_declassify state (findMatchingApproval state call)]
    · exact hsecret
    · intro tok htok
      exact hnoDecl tok (findMatchingApproval_mem htok)
  have hnotLe : ¬((mkSymEnv state call).effConf ≤ (mkSymEnv state call).resConf) := by
    simp [mkSymEnv, heff, hpub, Conf.toNat]
  unfold evalSymAllows
  simp [mkSymEnv, hsink, heff, hpub, Conf.toNat] at hnotLe ⊢

end Airlock.SymCC
