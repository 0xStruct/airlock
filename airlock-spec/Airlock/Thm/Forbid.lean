import Airlock.Spec.Eval

/-!
# Theorem 1: Forbid Always Wins (`forbid_trumps_permit`)

If any policy in `policies` has effect `Forbid` and matches `(state, call)`,
then `preEval` is guaranteed to return `Deny` (and never `Allow`), regardless
of any `Permit` or `RequireApproval` policies or approval tokens.
-/

namespace Airlock

private theorem findFirstMatching_some_of_mem {state : SessionState} {call : ToolCall}
    {eff : Effect} {policies : PolicySet} {p : Policy}
    (hmem : p ∈ policies)
    (heff : p.effect = eff)
    (hmatch : policyMatches state call p = true) :
    ∃ fp, findFirstMatching state call eff policies = some fp := by
  unfold findFirstMatching
  have hsome : (policies.find? (fun q => q.effect == eff && policyMatches state call q)).isSome = true := by
    rw [List.find?_isSome]
    exact ⟨p, hmem, by simp [heff, hmatch]⟩
  cases hfind : policies.find? (fun q => q.effect == eff && policyMatches state call q) with
  | none => simp [hfind] at hsome
  | some fp => exact ⟨fp, rfl⟩

theorem forbid_trumps_permit (state : SessionState) (policies : PolicySet) (call : ToolCall)
    (hforbid : ∃ p ∈ policies, p.effect = .Forbid ∧ policyMatches state call p = true) :
    (preEval state policies call).1.kind = .Deny := by
  rcases hforbid with ⟨p, hmem, heff, hmatch⟩
  rcases findFirstMatching_some_of_mem hmem heff hmatch with ⟨fp, hfp⟩
  unfold preEval
  split
  · rfl
  · split
    · rfl
    · simp [hfp, Decision.deny]

theorem forbid_never_allows (state : SessionState) (policies : PolicySet) (call : ToolCall)
    (hforbid : ∃ p ∈ policies, p.effect = .Forbid ∧ policyMatches state call p = true) :
    (preEval state policies call).1.kind ≠ .Allow := by
  rw [forbid_trumps_permit state policies call hforbid]
  decide

end Airlock
