import Airlock.Spec.Eval

/-!
# Theorem 4: Delegation Attenuation & Bounded Hop Depth

Proves OWASP Agentic ASI03 properties for `spawnSubagent`:
1. `delegation_attenuation`: child capabilities are always a subset of parent capabilities.
2. `delegation_depth_bounded`: child depth increments by 1 and remains bounded by
   `child.maxDepth ≤ parent.maxDepth`.
3. `delegation_preserves_origin_and_taint`: child inherits originating user identity
   and parent taint label, and never receives parent approval tokens.
-/

namespace Airlock

theorem delegation_attenuation (parent : SessionState) (req : SubagentRequest)
    (child : SessionState)
    (h : spawnSubagent parent req = (Decision.allow, some child)) :
    ∀ c, child.principal.caps.contains c = true → parent.principal.caps.contains c = true := by
  unfold spawnSubagent at h
  split at h
  · simp [Decision.allow, Decision.deny] at h
  · split at h
    · simp [Decision.allow, Decision.deny] at h
    · dsimp only at h
      split at h
      · simp [Decision.allow, Decision.deny] at h
      · injection h with _ hchild
        injection hchild with hchildEq
        rw [← hchildEq]
        intro c hc
        have hmem : c ∈ req.requestedCaps.filter (fun x => parent.principal.caps.contains x) :=
          List.elem_iff.mp hc
        exact (List.mem_filter.mp hmem).2

theorem delegation_depth_bounded (parent : SessionState) (req : SubagentRequest)
    (child : SessionState)
    (h : spawnSubagent parent req = (Decision.allow, some child)) :
    child.principal.depth = parent.principal.depth + 1 ∧
    child.principal.depth ≤ child.principal.maxDepth ∧
    child.principal.maxDepth ≤ parent.principal.maxDepth := by
  unfold spawnSubagent at h
  split at h
  · simp [Decision.allow, Decision.deny] at h
  · split at h
    · simp [Decision.allow, Decision.deny] at h
    · dsimp only at h
      split at h
      · simp [Decision.allow, Decision.deny] at h
      · rename_i _ _ hnotGt
        injection h with _ hchild
        injection hchild with hchildEq
        rw [← hchildEq]
        dsimp only
        refine ⟨rfl, ?_, Nat.min_le_left _ _⟩
        omega

theorem delegation_preserves_origin_and_taint (parent : SessionState) (req : SubagentRequest)
    (child : SessionState)
    (h : spawnSubagent parent req = (Decision.allow, some child)) :
    child.principal.originUser = parent.principal.originUser ∧
    child.label = parent.label ∧
    child.approvals = [] := by
  unfold spawnSubagent at h
  split at h
  · simp [Decision.allow, Decision.deny] at h
  · split at h
    · simp [Decision.allow, Decision.deny] at h
    · dsimp only at h
      split at h
      · simp [Decision.allow, Decision.deny] at h
      · injection h with _ hchild
        injection hchild with hchildEq
        rw [← hchildEq]
        exact ⟨rfl, rfl, rfl⟩

end Airlock
