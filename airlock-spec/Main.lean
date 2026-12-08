import Airlock
import Airlock.Validation.Validator

open Lean Airlock

private def processLine (line : String) : Except String String := do
  let json ← Json.parse line
  match json.getObjValAs? String "op" with
  | .ok "spawn" =>
      let req ← fromJson? (α := OracleSpawnRequest) json
      let (dec, child) := spawnSubagent req.state req.req
      let resp : OracleSpawnResponse := { decision := dec, child := child }
      pure (toJson resp).compress
  | .ok "validate" =>
      let policies ← json.getObjValAs? PolicySet "policies"
      let errs := validatePolicySet policies
      let resp : OracleValidateResponse := { valid := errs.isEmpty, errorCount := errs.length }
      pure (toJson resp).compress
  | .ok "symcc-exfil" =>
      let policies ← json.getObjValAs? PolicySet "policies"
      pure (Json.mkObj [("smt2", Json.str (Airlock.SymCC.encodeExfilCheck policies))]).compress
  | .ok "symcc-implies" =>
      let oldPol ← json.getObjValAs? PolicySet "old_policies"
      let newPol ← json.getObjValAs? PolicySet "new_policies"
      pure (Json.mkObj [("smt2", Json.str (Airlock.SymCC.encodeImpliesCheck oldPol newPol))]).compress
  | .ok "symcc-disjoint" =>
      let p1 ← json.getObjValAs? PolicySet "p1"
      let p2 ← json.getObjValAs? PolicySet "p2"
      pure (Json.mkObj [("smt2", Json.str (Airlock.SymCC.encodeDisjointCheck p1 p2))]).compress
  | .ok other =>
      throw s!"unknown op '{other}'"
  | .error _ =>
      let req ← fromJson? (α := OracleTraceRequest) json
      let res := evalTrace req.state req.policies req.steps
      pure (toJson res).compress

partial def runLoop (stdin : IO.FS.Stream) : IO UInt32 := do
  let line ← stdin.getLine
  if line.isEmpty then
    return 0
  let trimmed := line.trimAscii.toString
  if trimmed.isEmpty then
    runLoop stdin
  else
    match processLine trimmed with
    | .ok out =>
        IO.println out
        (← IO.getStdout).flush
        runLoop stdin
    | .error err =>
        IO.eprintln s!"airlock-oracle error: {err}"
        return 1

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--version"] =>
      IO.println s!"airlock-oracle {Airlock.specVersion}"
      return 0
  | [] =>
      let stdin ← IO.getStdin
      runLoop stdin
  | _ =>
      IO.eprintln "Usage: airlock-oracle [--version] < requests.jsonl"
      return 2
