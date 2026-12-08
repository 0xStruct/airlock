import Airlock.Spec.Eval

/-!
# Theorem 2: Exfiltration Non-Interference & Replay Protection

Proves:
1. Session confidentiality is monotonically non-decreasing across every step
   and trace (`step_conf_monotone`, `trace_conf_monotone`).
2. `usedNonces` grows monotonically and prevents approval token replay
   (`replay_protection`).
3. **Exfiltration Non-Interference (`exfiltration_non_interference`):**
   Once a session reaches `Conf.Secret`, if no valid `Declassify`/`Both`
   approval token is present in `state.approvals`, then NO subsequent tool
   call in ANY multi-step trace can be allowed to write to a sink with
   clearance `< Secret` (e.g., `Public` or `Internal`).
-/

namespace Airlock

theorem postEval_conf_monotone (state : SessionState) (pending : PendingOp) (res : ResultMeta) :
    Conf.leq state.label.conf (postEval state pending res).2.label.conf = true := by
  unfold postEval
  dsimp only
  cases hsrc : pending.call.isSource <;> cases hsec : res.containsSecret
  · simp [Conf.leq_refl]
  · simp [Conf.leq_join_left]
  · simp [SecurityLabel.taintCombine, Conf.leq_join_left]
  · simp only [SecurityLabel.taintCombine]
    exact Conf.leq_trans (Conf.leq_join_left state.label.conf res.label.conf)
      (Conf.leq_join_left (Conf.join state.label.conf res.label.conf) .Secret)

theorem step_conf_monotone (state : SessionState) (policies : PolicySet) (step : TraceStep) :
    Conf.leq state.label.conf (evalStep state policies step).state.label.conf = true := by
  unfold evalStep
  cases hpre : preEval state policies step.call with
  | mk dec pending? =>
      cases pending? with
      | none => exact Conf.leq_refl state.label.conf
      | some pending => exact postEval_conf_monotone state pending step.result

private theorem evalTrace_go_conf_monotone (policies : PolicySet) (steps : List TraceStep)
    (st : SessionState) (acc : List StepResult) :
    Conf.leq st.label.conf (evalTrace.go policies st acc steps).finalState.label.conf = true := by
  induction steps generalizing st acc with
  | nil => exact Conf.leq_refl st.label.conf
  | cons step rest ih =>
      unfold evalTrace.go
      exact Conf.leq_trans (step_conf_monotone st policies step)
        (ih (evalStep st policies step).state (evalStep st policies step :: acc))

theorem trace_conf_monotone (state : SessionState) (policies : PolicySet) (steps : List TraceStep) :
    Conf.leq state.label.conf (evalTrace state policies steps).finalState.label.conf = true :=
  evalTrace_go_conf_monotone policies steps state []

theorem postEval_approvals_subset (state : SessionState) (pending : PendingOp) (res : ResultMeta)
    {tok : ApprovalToken} (h : tok ∈ (postEval state pending res).2.approvals) :
    tok ∈ state.approvals := by
  unfold postEval at h
  cases hcn : pending.consumedNonce with
  | none => simpa [hcn] using h
  | some n =>
      simp [hcn] at h
      exact h.1

theorem step_approvals_subset (state : SessionState) (policies : PolicySet) (step : TraceStep)
    {tok : ApprovalToken} (h : tok ∈ (evalStep state policies step).state.approvals) :
    tok ∈ state.approvals := by
  unfold evalStep at h
  cases hpre : preEval state policies step.call with
  | mk dec pending? =>
      cases pending? with
      | none => simpa [hpre] using h
      | some pending =>
          simp [hpre] at h
          exact postEval_approvals_subset state pending step.result h

theorem replay_protection (state : SessionState) (call : ToolCall) (nonce : String)
    (hcall : call.approvalNonce = some nonce)
    (hused : state.usedNonces.contains nonce = true) :
    findMatchingApproval state call = none := by
  unfold findMatchingApproval
  simp only [hcall, hused, ↓reduceIte]

theorem postEval_records_used_nonce (state : SessionState) (pending : PendingOp) (res : ResultMeta)
    (nonce : String) (h : pending.consumedNonce = some nonce) :
    (postEval state pending res).2.usedNonces.contains nonce = true := by
  unfold postEval
  simp [h]

theorem findMatchingApproval_mem {state : SessionState} {call : ToolCall} {tok : ApprovalToken}
    (h : findMatchingApproval state call = some tok) :
    tok ∈ state.approvals := by
  unfold findMatchingApproval at h
  cases hnonce : call.approvalNonce with
  | none => simp [hnonce] at h
  | some n =>
      simp only [hnonce] at h
      split at h
      · simp at h
      · exact List.mem_of_find?_eq_some h

theorem effectiveLabel_conf_unchanged_without_declassify (state : SessionState)
    (tok? : Option ApprovalToken)
    (hno : ∀ tok, tok? = some tok → tok.scope.coversDeclassify = false) :
    (effectiveLabelForSink state tok?).conf = state.label.conf := by
  cases tok? with
  | none => rfl
  | some tok =>
      have hf := hno tok rfl
      simp [effectiveLabelForSink, hf]

theorem single_step_no_exfil (state : SessionState) (policies : PolicySet) (call : ToolCall)
    (hsecret : state.label.conf = .Secret)
    (hsink : call.isSink = true)
    (hlow : call.resource.label.conf ≠ .Secret)
    (hnoDecl : ∀ tok ∈ state.approvals, tok.scope.coversDeclassify = false) :
    (preEval state policies call).1.kind ≠ .Allow := by
  have heff : (effectiveLabelForSink state (findMatchingApproval state call)).conf = .Secret := by
    rw [effectiveLabel_conf_unchanged_without_declassify state (findMatchingApproval state call)]
    · exact hsecret
    · intro tok htok
      exact hnoDecl tok (findMatchingApproval_mem htok)
  have hnotAllow : SecurityLabel.confAllowsSink
      (effectiveLabelForSink state (findMatchingApproval state call)) call.resource.label = false := by
    unfold SecurityLabel.confAllowsSink
    rw [heff]
    cases hc : call.resource.label.conf with
    | Public => rfl
    | Internal => rfl
    | Secret => exact absurd hc hlow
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
              simp [hsink, hnotAllow, Decision.deny]

theorem evalTrace_go_results (policies : PolicySet) (steps : List TraceStep)
    (st : SessionState) (acc : List StepResult) :
    (evalTrace.go policies st acc steps).results =
      acc.reverse ++ (evalTrace.go policies st [] steps).results := by
  induction steps generalizing st acc with
  | nil => simp [evalTrace.go]
  | cons step rest ih =>
      unfold evalTrace.go
      rw [ih (evalStep st policies step).state (evalStep st policies step :: acc)]
      rw [ih (evalStep st policies step).state [evalStep st policies step]]
      simp [List.append_assoc]

theorem evalTrace_cons_results (state : SessionState) (policies : PolicySet)
    (step : TraceStep) (rest : List TraceStep) :
    (evalTrace state policies (step :: rest)).results =
      evalStep state policies step ::
        (evalTrace (evalStep state policies step).state policies rest).results := by
  unfold evalTrace
  conv => lhs; unfold evalTrace.go
  rw [evalTrace_go_results]
  simp

theorem exfiltration_non_interference (state : SessionState) (policies : PolicySet)
    (steps : List TraceStep)
    (hsecret : state.label.conf = .Secret)
    (hnoDecl : ∀ tok ∈ state.approvals, tok.scope.coversDeclassify = false) :
    ∀ pair ∈ steps.zip (evalTrace state policies steps).results,
      pair.1.call.isSink = true →
      pair.1.call.resource.label.conf ≠ .Secret →
      pair.2.decision.kind ≠ .Allow := by
  induction steps generalizing state with
  | nil =>
      intro pair hmem
      simp at hmem
  | cons step rest ih =>
      rw [evalTrace_cons_results, List.zip_cons_cons]
      intro pair hmem hsink hlow
      simp only [List.mem_cons] at hmem
      rcases hmem with rfl | htail
      · dsimp only at hsink hlow ⊢
        have hstepDec : (evalStep state policies step).decision = (preEval state policies step.call).1 := by
          unfold evalStep
          cases preEval state policies step.call with
          | mk dec pending? =>
              cases pending? <;> rfl
        rw [hstepDec]
        exact single_step_no_exfil state policies step.call hsecret hsink hlow hnoDecl
      · have hnextSecret : (evalStep state policies step).state.label.conf = .Secret := by
          have hle := step_conf_monotone state policies step
          rw [hsecret] at hle
          exact Conf.secret_leq_eq hle
        have hnextNoDecl :
            ∀ tok ∈ (evalStep state policies step).state.approvals,
              tok.scope.coversDeclassify = false := by
          intro tok htok
          exact hnoDecl tok (step_approvals_subset state policies step htok)
        exact ih (evalStep state policies step).state hnextSecret hnextNoDecl pair htail hsink hlow

end Airlock
