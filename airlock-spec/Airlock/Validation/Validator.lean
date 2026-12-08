import Airlock.Spec.Types

/-!
# Policy Well-Formedness & Schema Validator

Checks structural and static invariants on `PolicySet` before deployment:
- Non-empty unique policy IDs
- Non-empty action and resource target lists
- Non-empty prefix strings in `ResourcePrefix`
- Bounded condition AST depth (prevents pathological recursion / SMT blowup)
-/

namespace Airlock

inductive ValidationError where
  | EmptyPolicyId
  | DuplicatePolicyId (id : String)
  | EmptyActionKinds (id : String)
  | EmptyResourceKinds (id : String)
  | EmptyResourcePrefix (id : String)
  | ConditionTooDeep (id : String) (maxDepth : Nat)
  deriving Repr, BEq, DecidableEq

def maxCondDepth : Nat := 32

def condDepth : PolicyCond → Nat
  | .Always => 1
  | .SessionConfAtLeast _ => 1
  | .SessionIntegAtMost _ => 1
  | .ResourcePrefix _ => 1
  | .And lhs rhs => 1 + max (condDepth lhs) (condDepth rhs)
  | .Or lhs rhs => 1 + max (condDepth lhs) (condDepth rhs)
  | .Not inner => 1 + condDepth inner

def hasEmptyPrefix : PolicyCond → Bool
  | .Always => false
  | .SessionConfAtLeast _ => false
  | .SessionIntegAtMost _ => false
  | .ResourcePrefix p => p.isEmpty
  | .And lhs rhs => hasEmptyPrefix lhs || hasEmptyPrefix rhs
  | .Or lhs rhs => hasEmptyPrefix lhs || hasEmptyPrefix rhs
  | .Not inner => hasEmptyPrefix inner

def validatePolicy (p : Policy) : List ValidationError :=
  let errs0 := if p.id.isEmpty then [ValidationError.EmptyPolicyId] else []
  let errs1 := if p.actionKinds.isEmpty then [ValidationError.EmptyActionKinds p.id] else []
  let errs2 := if p.resourceKinds.isEmpty then [ValidationError.EmptyResourceKinds p.id] else []
  let errs3 := if hasEmptyPrefix p.cond then [ValidationError.EmptyResourcePrefix p.id] else []
  let errs4 :=
    if condDepth p.cond > maxCondDepth then
      [ValidationError.ConditionTooDeep p.id maxCondDepth]
    else []
  errs0 ++ errs1 ++ errs2 ++ errs3 ++ errs4

def findDuplicateIds (policies : PolicySet) : List ValidationError :=
  let rec go (seen : List String) (acc : List ValidationError) :
      List Policy → List ValidationError
    | [] => acc.reverse
    | p :: rest =>
        if !p.id.isEmpty && seen.contains p.id then
          go seen (ValidationError.DuplicatePolicyId p.id :: acc) rest
        else
          go (p.id :: seen) acc rest
  go [] [] policies

def validatePolicySet (policies : PolicySet) : List ValidationError :=
  findDuplicateIds policies ++ policies.flatMap validatePolicy

def isValidPolicySet (policies : PolicySet) : Bool :=
  (validatePolicySet policies).isEmpty

theorem valid_policy_has_nonempty_targets {p : Policy}
    (h : validatePolicy p = []) :
    p.actionKinds ≠ [] ∧ p.resourceKinds ≠ [] := by
  unfold validatePolicy at h
  simp only [List.append_eq_nil_iff] at h
  rcases h with ⟨⟨⟨⟨_, hAct⟩, hRes⟩, _⟩, _⟩
  constructor
  · intro heq
    simp [heq] at hAct
  · intro heq
    simp [heq] at hRes

end Airlock
