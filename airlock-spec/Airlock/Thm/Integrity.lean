import Airlock.Thm.NonInterference

/-!
# Theorem 3: Integrity Confinement (`integrity_confinement`)

Proves the Biba dual of Exfiltration Non-Interference:
1. Session integrity is monotonically non-increasing across every step and
   trace (`step_integ_antitone`, `trace_integ_antitone`).
2. **Integrity Confinement (`integrity_confinement`):** Once a session becomes
   tainted with `Integ.Untrusted` (e.g., after reading an untrusted webpage,
   PR body, or third-party repo), if no valid `Endorse`/`Both` approval token
   is present in `state.approvals`, then NO subsequent tool call in ANY
   multi-step trace can invoke a sink requiring `Verified` or `Trusted`
   integrity.
-/

namespace Airlock

theorem postEval_integ_antitone (state : SessionState) (pending : PendingOp) (res : ResultMeta) :
    Integ.leq (postEval state pending res).2.label.integ state.label.integ = true := by
  unfold postEval
  dsimp only
  cases hsrc : pending.call.isSource <;> cases hsec : res.containsSecret
  · simp [Integ.leq_refl]
  · simp [Integ.leq_refl]
  · simp [SecurityLabel.taintCombine, Integ.meet_leq_left]
  · simp [SecurityLabel.taintCombine, Integ.meet_leq_left]

theorem step_integ_antitone (state : SessionState) (policies : PolicySet) (step : TraceStep) :
    Integ.leq (evalStep state policies step).state.label.integ state.label.integ = true := by
  unfold evalStep
  cases hpre : preEval state policies step.call with
  | mk dec pending? =>
      cases pending? with
      | none => exact Integ.leq_refl state.label.integ
      | some pending => exact postEval_integ_antitone state pending step.result

private theorem evalTrace_go_integ_antitone (policies : PolicySet) (steps : List TraceStep)
    (st : SessionState) (acc : List StepResult) :
    Integ.leq (evalTrace.go policies st acc steps).finalState.label.integ st.label.integ = true := by
  induction steps generalizing st acc with
  | nil => exact Integ.leq_refl st.label.integ
  | cons step rest ih =>
      unfold evalTrace.go
      exact Integ.leq_trans
        (ih (evalStep st policies step).state (evalStep st policies step :: acc))
        (step_integ_antitone st policies step)

theorem trace_integ_antitone (state : SessionState) (policies : PolicySet) (steps : List TraceStep) :
    Integ.leq (evalTrace state policies steps).finalState.label.integ state.label.integ = true :=
  evalTrace_go_integ_antitone policies steps state []

theorem effectiveLabel_integ_unchanged_without_endorse (state : SessionState)
    (tok? : Option ApprovalToken)
    (hno : ∀ tok, tok? = some tok → tok.scope.coversEndorse = false) :
    (effectiveLabelForSink state tok?).integ = state.label.integ := by
  cases tok? with
  | none => rfl
  | some tok =>
      have hf := hno tok rfl
      simp [effectiveLabelForSink, hf]

theorem single_step_no_integrity_violation (state : SessionState) (policies : PolicySet)
    (call : ToolCall)
    (huntrusted : state.label.integ = .Untrusted)
    (hsink : call.isSink = true)
    (hhigh : call.resource.label.integ ≠ .Untrusted)
    (hnoEndorse : ∀ tok ∈ state.approvals, tok.scope.coversEndorse = false) :
    (preEval state policies call).1.kind ≠ .Allow := by
  have heff : (effectiveLabelForSink state (findMatchingApproval state call)).integ = .Untrusted := by
    rw [effectiveLabel_integ_unchanged_without_endorse state (findMatchingApproval state call)]
    · exact huntrusted
    · intro tok htok
      exact hnoEndorse tok (findMatchingApproval_mem htok)
  have hnotAllow : SecurityLabel.integAllowsSink
      (effectiveLabelForSink state (findMatchingApproval state call)) call.resource.label = false := by
    unfold SecurityLabel.integAllowsSink
    rw [heff]
    cases hi : call.resource.label.integ with
    | Untrusted => exact absurd hi hhigh
    | Verified => rfl
    | Trusted => rfl
  unfold preEval
  split
  · simp [Decision.deny]
  · split
    · simp [Decision.deny]
    · cases hf : findFirstMatching state call .Forbid policies with
      | some _ => simp [Decision.deny]
      | none =>
          simp only
          split
          · simp [Decision.deny]
          · split
            · rename_i hne
              intro hall
              have hne' : (evalPolicyDecision policies state call (findMatchingApproval state call).isSome).kind ≠ .Allow := by
                simpa using hne
              exact hne' hall
            · unfold evalSinkCheck
              simp only [hsink, ↓reduceIte]
              split
              · simp [Decision.deny]
              · simp [hnotAllow, Decision.deny]

theorem integrity_confinement (state : SessionState) (policies : PolicySet)
    (steps : List TraceStep)
    (huntrusted : state.label.integ = .Untrusted)
    (hnoEndorse : ∀ tok ∈ state.approvals, tok.scope.coversEndorse = false) :
    ∀ pair ∈ steps.zip (evalTrace state policies steps).results,
      pair.1.call.isSink = true →
      pair.1.call.resource.label.integ ≠ .Untrusted →
      pair.2.decision.kind ≠ .Allow := by
  induction steps generalizing state with
  | nil =>
      intro pair hmem
      simp at hmem
  | cons step rest ih =>
      rw [evalTrace_cons_results, List.zip_cons_cons]
      intro pair hmem hsink hhigh
      simp only [List.mem_cons] at hmem
      rcases hmem with rfl | htail
      · dsimp only at hsink hhigh ⊢
        have hstepDec : (evalStep state policies step).decision = (preEval state policies step.call).1 := by
          unfold evalStep
          cases preEval state policies step.call with
          | mk dec pending? =>
              cases pending? <;> rfl
        rw [hstepDec]
        exact single_step_no_integrity_violation state policies step.call
          huntrusted hsink hhigh hnoEndorse
      · have hnextUntrusted : (evalStep state policies step).state.label.integ = .Untrusted := by
          have hle := step_integ_antitone state policies step
          rw [huntrusted] at hle
          exact Integ.leq_untrusted_eq hle
        have hnextNoEndorse :
            ∀ tok ∈ (evalStep state policies step).state.approvals,
              tok.scope.coversEndorse = false := by
          intro tok htok
          exact hnoEndorse tok (step_approvals_subset state policies step htok)
        exact ih (evalStep state policies step).state hnextUntrusted hnextNoEndorse
          pair htail hsink hhigh

end Airlock
