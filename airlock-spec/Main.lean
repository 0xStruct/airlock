import Airlock

open Lean Airlock

private def processLine (line : String) : Except String String := do
  let json ← Json.parse line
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
      IO.eprintln "Usage: airlock-oracle [--version] < traces.jsonl"
      return 2
