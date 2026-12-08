import Airlock.Spec.Eval

/-!
# Theorem 6: Determinism & Totality (`eval_deterministic_and_total`)

Because Lean 4's kernel requires every non-`partial` function to be total and
pure, `preEval`, `postEval`, `evalStep`, and `evalTrace` are guaranteed to
terminate and produce unique outputs. This module records explicit existence,
uniqueness, and trace-length preservation theorems for downstream certification.
-/

namespace Airlock

theorem preEval_deterministic (state : SessionState) (policies : PolicySet) (call : ToolCall) :
    ∃ res, preEval state policies call = res ∧ ∀ res', preEval state policies call = res' → res' = res :=
  ⟨preEval state policies call, rfl, fun _ h => h.symm⟩

theorem postEval_deterministic (state : SessionState) (pending : PendingOp) (res : ResultMeta) :
    ∃ out, postEval state pending res = out ∧ ∀ out', postEval state pending res = out' → out' = out :=
  ⟨postEval state pending res, rfl, fun _ h => h.symm⟩

theorem evalStep_deterministic (state : SessionState) (policies : PolicySet) (step : TraceStep) :
    ∃ out, evalStep state policies step = out ∧ ∀ out', evalStep state policies step = out' → out' = out :=
  ⟨evalStep state policies step, rfl, fun _ h => h.symm⟩

theorem evalTrace_deterministic_and_total (state : SessionState) (policies : PolicySet)
    (steps : List TraceStep) :
    ∃ out, evalTrace state policies steps = out ∧ ∀ out', evalTrace state policies steps = out' → out' = out :=
  ⟨evalTrace state policies steps, rfl, fun _ h => h.symm⟩

private theorem evalTrace_go_length (policies : PolicySet) (steps : List TraceStep)
    (st : SessionState) (acc : List StepResult) :
    (evalTrace.go policies st acc steps).results.length = acc.length + steps.length := by
  induction steps generalizing st acc with
  | nil => simp [evalTrace.go]
  | cons step rest ih =>
      unfold evalTrace.go
      rw [ih]
      simp only [List.length_cons]
      omega

theorem evalTrace_preserves_length (state : SessionState) (policies : PolicySet)
    (steps : List TraceStep) :
    (evalTrace state policies steps).results.length = steps.length := by
  unfold evalTrace
  simpa using evalTrace_go_length policies steps state []

end Airlock
