import Airlock.Spec.Eval

/-!
# Theorem 5: Monotonic Policy Narrowing

Proves that tightening a policy set can never escalate privileges (never turns
a non-`Allow` decision into `Allow`):
1. `add_forbid_monotone`: Adding a `Forbid` policy can only preserve or narrow access.
2. `remove_permit_monotone`: Removing a `Permit` policy can only preserve or narrow access.
-/

namespace Airlock

private theorem findFirstMatching_cons_ne {state : SessionState} {call : ToolCall}
    {eff : Effect} {p : Policy} {policies : PolicySet} (hne : p.effect ≠ eff) :
    findFirstMatching state call eff (p :: policies) =
      findFirstMatching state call eff policies := by
  unfold findFirstMatching
  have hbeq : (p.effect == eff) = false := beq_false_of_ne hne
  simp [List.find?, hbeq]

private theorem evalPolicyDecision_add_forbid {policies : PolicySet} {state : SessionState}
    {call : ToolCall} {p : Policy} {hasToken : Bool} (hforbid : p.effect = .Forbid) :
    evalPolicyDecision (p :: policies) state call hasToken =
      evalPolicyDecision policies state call hasToken := by
  have hnePermit : p.effect ≠ .Permit := by rw [hforbid]; decide
  have hneReq : p.effect ≠ .RequireApproval := by rw [hforbid]; decide
  unfold evalPolicyDecision
  rw [findFirstMatching_cons_ne hnePermit, findFirstMatching_cons_ne hneReq]

private theorem evalPolicyDecision_add_permit_allow {policies : PolicySet} {state : SessionState}
    {call : ToolCall} {p : Policy} {hasToken : Bool}
    (hpermit : p.effect = .Permit)
    (hallow : (evalPolicyDecision policies state call hasToken).kind = .Allow) :
    (evalPolicyDecision (p :: policies) state call hasToken).kind = .Allow := by
  have hneReq : p.effect ≠ .RequireApproval := by rw [hpermit]; decide
  unfold evalPolicyDecision at hallow ⊢
  rw [findFirstMatching_cons_ne hneReq]
  cases hreq : findFirstMatching state call .RequireApproval policies with
  | some reqPol =>
      simp only [hreq] at hallow ⊢
      exact hallow
  | none =>
      simp only [hreq] at hallow ⊢
      cases hpermTail : findFirstMatching state call .Permit policies with
      | none =>
          simp [hpermTail, Decision.deny] at hallow
      | some permPol =>
          have hpermCons :
              ∃ q, findFirstMatching state call .Permit (p :: policies) = some q := by
            unfold findFirstMatching at hpermTail ⊢
            simp only [List.find?]
            split
            · exact ⟨p, rfl⟩
            · exact ⟨permPol, hpermTail⟩
          rcases hpermCons with ⟨q, hq⟩
          simp [hq, Decision.allow]

theorem add_forbid_monotone (state : SessionState) (policies : PolicySet)
    (p : Policy) (call : ToolCall)
    (hforbid : p.effect = .Forbid)
    (hallow : (preEval state (p :: policies) call).1.kind = .Allow) :
    (preEval state policies call).1.kind = .Allow := by
  unfold preEval at hallow ⊢
  split at hallow
  · simp [Decision.deny] at hallow
  · rename_i hdepth
    simp only [hdepth, ↓reduceIte]
    split at hallow
    · simp [Decision.deny] at hallow
    · rename_i hcap
      simp only [hcap]
      cases hf : findFirstMatching state call .Forbid (p :: policies) with
      | some _ => simp [hf, Decision.deny] at hallow
      | none =>
          have hfTail : findFirstMatching state call .Forbid policies = none := by
            unfold findFirstMatching at hf ⊢
            simp only [List.find?] at hf
            split at hf
            · simp at hf
            · exact hf
          simp only [hf, evalPolicyDecision_add_forbid hforbid] at hallow
          simp only [hfTail]
          exact hallow

theorem remove_permit_monotone (state : SessionState) (policies : PolicySet)
    (p : Policy) (call : ToolCall)
    (hpermit : p.effect = .Permit)
    (hallow : (preEval state policies call).1.kind = .Allow) :
    (preEval state (p :: policies) call).1.kind = .Allow := by
  have hneForbid : p.effect ≠ .Forbid := by rw [hpermit]; decide
  unfold preEval at hallow ⊢
  split at hallow
  · simp [Decision.deny] at hallow
  · rename_i hdepth
    simp only [hdepth, ↓reduceIte]
    split at hallow
    · simp [Decision.deny] at hallow
    · rename_i hcap
      simp only [hcap]
      rw [findFirstMatching_cons_ne hneForbid]
      cases hf : findFirstMatching state call .Forbid policies with
      | some _ => simp [hf, Decision.deny] at hallow
      | none =>
          simp only [hf] at hallow ⊢
          split at hallow
          · simp [Decision.deny] at hallow
          · rename_i htok
            simp only [htok]
            split at hallow
            · rename_i hnotAllow
              exfalso
              have hne : (evalPolicyDecision policies state call (findMatchingApproval state call).isSome).kind ≠ .Allow := by
                simpa using hnotAllow
              exact hne hallow
            · rename_i hpolAllow
              have hpolAllowEq :
                  (evalPolicyDecision policies state call (findMatchingApproval state call).isSome).kind = .Allow := by
                simpa using hpolAllow
              have hconsAllow := evalPolicyDecision_add_permit_allow hpermit hpolAllowEq
              have hnotNe :
                  ((evalPolicyDecision (p :: policies) state call (findMatchingApproval state call).isSome).kind != .Allow) = false := by
                simp [hconsAllow]
              simp only [hnotNe, Bool.false_eq_true, ↓reduceIte]
              exact hallow

end Airlock
