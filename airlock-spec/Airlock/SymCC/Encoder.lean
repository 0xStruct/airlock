import Airlock.Spec.Eval

/-!
# Symbolic Policy Compiler (`Airlock.SymCC.Encoder`)

Compiles `PolicySet` authorization & 2D IFC semantics into SMT-LIB2 (`QF_LIA`)
for automated verification via `cvc5` / `z3`:
- `encodeExfilCheck`: checks if any state with `conf = Secret` (and no declassify token)
  can be allowed to write to a `Public` sink.
- `encodeImpliesCheck`: checks if `newPol` can allow any `(state, call)` that `oldPol` denies
  (monotonic policy refinement check).
- `encodeDisjointCheck`: checks if `p1` and `p2` can both allow the same `(state, call)`.
-/

namespace Airlock.SymCC

def actionKindCode : ActionKind → Nat
  | .FsRead => 0
  | .FsWrite => 1
  | .NetRequest => 2
  | .ShellExec => 3
  | .McpCall => 4
  | .SubagentSpawn => 5
  | .Declassify => 6
  | .Endorse => 7

def resourceKindCode : ResourceKind → Nat
  | .FilePath => 0
  | .Host => 1
  | .McpTool => 2
  | .Repo => 3
  | .Command => 4

/-- Collects all distinct `ResourcePrefix` strings referenced in a `PolicyCond`. -/
def collectCondPrefixes : PolicyCond → List String
  | .Always => []
  | .SessionConfAtLeast _ => []
  | .SessionIntegAtMost _ => []
  | .ResourcePrefix p => [p]
  | .And l r => collectCondPrefixes l ++ collectCondPrefixes r
  | .Or l r => collectCondPrefixes l ++ collectCondPrefixes r
  | .Not inner => collectCondPrefixes inner

def collectPrefixes (policies : PolicySet) : List String :=
  (policies.flatMap (fun p => collectCondPrefixes p.cond)).eraseDups

private def smtOrList : List String → String
  | [] => "false"
  | [x] => x
  | xs => "(or " ++ String.intercalate " " xs ++ ")"

private def smtAndList : List String → String
  | [] => "true"
  | [x] => x
  | xs => "(and " ++ String.intercalate " " xs ++ ")"

def encodeCond (prefixes : List String) : PolicyCond → String
  | .Always => "true"
  | .SessionConfAtLeast c => s!"(>= s_conf {c.toNat})"
  | .SessionIntegAtMost i => s!"(<= s_integ {i.toNat})"
  | .ResourcePrefix p =>
      match prefixes.idxOf? p with
      | some idx => s!"pref_{idx}"
      | none => "false"
  | .And l r => s!"(and {encodeCond prefixes l} {encodeCond prefixes r})"
  | .Or l r => s!"(or {encodeCond prefixes l} {encodeCond prefixes r})"
  | .Not inner => s!"(not {encodeCond prefixes inner})"

def encodePolicyMatches (prefixes : List String) (p : Policy) : String :=
  let acts := smtOrList (p.actionKinds.map fun a => s!"(= act_kind {actionKindCode a})")
  let ress := smtOrList (p.resourceKinds.map fun r => s!"(= res_kind {resourceKindCode r})")
  let c := encodeCond prefixes p.cond
  s!"(and {acts} {ress} {c})"

/-- Encodes whether `policies` permits `(s_conf, s_integ, act_kind, res_kind, has_cap, has_tok, ...)`. -/
def encodePolicySetAllows (prefixes : List String) (policies : PolicySet) : String :=
  let forbids := policies.filter (·.effect == .Forbid)
  let reqs := policies.filter (·.effect == .RequireApproval)
  let permits := policies.filter (·.effect == .Permit)
  let noForbid := smtAndList (forbids.map fun p => s!"(not {encodePolicyMatches prefixes p})")
  let anyReq := smtOrList (reqs.map (encodePolicyMatches prefixes))
  let anyPermit := smtOrList (permits.map (encodePolicyMatches prefixes))
  let polAllow :=
    s!"(and {noForbid} (ite {anyReq} has_tok {anyPermit}))"
  let sinkOk :=
    "(ite is_sink (and (<= eff_conf res_conf) (<= res_integ eff_integ)) true)"
  s!"(and (<= depth max_depth) has_cap {polAllow} {sinkOk})"

private def smtPrelude (prefixes : List String) : String :=
  let prefDecls := (List.range prefixes.length).map fun i =>
    s!"(declare-const pref_{i} Bool)"
  String.intercalate "\n"
    ([ "(set-logic QF_LIA)"
     , "(declare-const s_conf Int)"
     , "(declare-const s_integ Int)"
     , "(declare-const eff_conf Int)"
     , "(declare-const eff_integ Int)"
     , "(declare-const res_conf Int)"
     , "(declare-const res_integ Int)"
     , "(declare-const act_kind Int)"
     , "(declare-const res_kind Int)"
     , "(declare-const depth Int)"
     , "(declare-const max_depth Int)"
     , "(declare-const has_cap Bool)"
     , "(declare-const has_tok Bool)"
     , "(declare-const has_declassify Bool)"
     , "(declare-const is_sink Bool)"
     , "(assert (and (<= 0 s_conf) (<= s_conf 2)))"
     , "(assert (and (<= 0 s_integ) (<= s_integ 2)))"
     , "(assert (and (<= 0 eff_conf) (<= eff_conf 2)))"
     , "(assert (and (<= 0 eff_integ) (<= eff_integ 2)))"
     , "(assert (and (<= 0 res_conf) (<= res_conf 2)))"
     , "(assert (and (<= 0 res_integ) (<= res_integ 2)))"
     , "(assert (and (<= 0 act_kind) (<= act_kind 7)))"
     , "(assert (and (<= 0 res_kind) (<= res_kind 4)))"
     , "(assert (>= depth 0))"
     , "(assert (>= max_depth 0))"
     , "(assert (=> (not has_declassify) (= eff_conf s_conf)))"
     ] ++ prefDecls)

/-- SMT-LIB2 query: can a `Secret` session without declassification write to a `Public` sink? -/
def encodeExfilCheck (policies : PolicySet) : String :=
  let prefixes := collectPrefixes policies
  let allowExpr := encodePolicySetAllows prefixes policies
  String.intercalate "\n"
    [ smtPrelude prefixes
    , "(assert (= s_conf 2))"
    , "(assert (= has_declassify false))"
    , "(assert (= is_sink true))"
    , "(assert (= res_conf 0))"
    , s!"(assert {allowExpr})"
    , "(check-sat)"
    , "(get-model)"
    ]

/-- SMT-LIB2 query: can `newPol` allow anything that `oldPol` does not allow? (`UNSAT` => `newPol ⊆ oldPol`). -/
def encodeImpliesCheck (oldPol newPol : PolicySet) : String :=
  let prefixes := collectPrefixes (oldPol ++ newPol)
  let oldAllow := encodePolicySetAllows prefixes oldPol
  let newAllow := encodePolicySetAllows prefixes newPol
  String.intercalate "\n"
    [ smtPrelude prefixes
    , s!"(assert {newAllow})"
    , s!"(assert (not {oldAllow}))"
    , "(check-sat)"
    , "(get-model)"
    ]

/-- SMT-LIB2 query: can `p1` and `p2` both allow the same `(state, call)`? (`UNSAT` => disjoint). -/
def encodeDisjointCheck (p1 p2 : PolicySet) : String :=
  let prefixes := collectPrefixes (p1 ++ p2)
  let allow1 := encodePolicySetAllows prefixes p1
  let allow2 := encodePolicySetAllows prefixes p2
  String.intercalate "\n"
    [ smtPrelude prefixes
    , s!"(assert {allow1})"
    , s!"(assert {allow2})"
    , "(check-sat)"
    , "(get-model)"
    ]

end Airlock.SymCC
