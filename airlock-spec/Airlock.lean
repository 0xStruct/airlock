import Airlock.Spec.Lattice
import Airlock.Spec.Types
import Airlock.Spec.Eval
import Airlock.Validation.Validator
import Airlock.Thm.Forbid
import Airlock.Thm.NonInterference
import Airlock.Thm.Integrity
import Airlock.Thm.Delegation
import Airlock.Thm.Monotonicity
import Airlock.Thm.Determinism
import Airlock.Json
import Airlock.SymCC.Encoder
import Airlock.Thm.SymCC
import Airlock.Tests

/-!
# Airlock Formal Specification (`airlock-spec`)

Executable Lean 4 specification, schema validator, mechanically verified
security theorems, and canonical JSON IR codecs for Airlock.
-/

namespace Airlock

def specVersion : String := "0.1.0"

end Airlock
