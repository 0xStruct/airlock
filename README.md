# Airlock

**Airlock** is a verification-guided authorization and Information-Flow Control (IFC) policy engine for autonomous AI agents (Claude Code, Codex CLI, Grok, and MCP tool-calling runtimes).

Inspired by AWS Cedar's **Verification-Guided Development (VGD)** methodology, Airlock separates formal soundness from runtime performance:

- **`airlock-spec/` (Lean 4):** Executable formal specification of the 2D `Confidentiality × Integrity` lattice, two-phase tool evaluation (`preEval` / `postEval`), bounded capability delegation, and mechanically proved security invariants.
- **`airlock-core/` (Rust):** Production policy evaluator, parser, and resource canonicalizer mirroring `airlock-spec`.
- **`airlock-diff/` (Rust + Lean 4):** Differential randomized testing harness comparing the compiled Lean 4 oracle (`airlock-oracle`) against `airlock-core`.
- **`airlock-runtime/` (Rust):** MCP proxy, agent harness hook CLI, HITL approval flow, and OS sandbox bridge.
- **`schema/ir.json`:** Shared canonical JSON intermediate representation between Lean 4 and Rust.

## Quick Local Dev Loop

```bash
# Fast inner loop: verify Lean 4 proofs, check zero sorrys, run Rust unit tests
make check

# Run fast differential smoke tests (Phase 2+)
make diff-fast

# Run deep differential fuzzing (Phase 2+)
make diff-deep
```

## Architecture Principles

1. **Untrusted LLM, Deterministic Enforcement:** The model proposes tool calls; Airlock enforces policy and taint state outside the model.
2. **2D Security Lattice:** Confidentiality (`Public ⊑ Internal ⊑ Secret`) prevents exfiltration; Integrity (`Untrusted ⊑ Verified ⊑ Trusted`) prevents prompt-injection control hijacking.
3. **Forbid Always Wins:** Explicit `forbid` rules override all `permit` rules.
4. **Zero `sorry`s in Proofs:** Every theorem in `airlock-spec` is machine-checked by the Lean 4 kernel on every commit.
