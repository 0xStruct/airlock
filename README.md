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

## Runtime boundaries

- The stdio proxy exposes tools from an operator-trusted upstream. It mediates `tools/call` and supports initialization, tool discovery, and ping. It forwards correlated text and structured tool results after classification. It declines resource and prompt requests, server-initiated requests, and opaque tool output. Upstream binaries and tool effect mappings are part of the trusted deployment.
- Keep policy, session storage, and hook installation under operator control. For Claude, install the generated hook configuration with a release that supports blocking command-hook failures and `PostToolUse.updatedToolOutput`. An interrupted hook session with an outstanding reservation requires a fresh session. The failure hook records taint from tool errors. The host controls display of its original errors and telemetry.
- For an approval, review the operation digest and run `approve` against the same state directory and session. Retrying identical arguments lets the runtime consume that approval before dispatch. An approval stays spent if dispatch or execution fails. Approvals from the previous hash format require reapproval.
- Raw shell calls through hooks and the proxy are blocked. Use the standalone offline macOS sandbox for operator-authorized shell execution. The command rejects unsupported platforms before launching the requested program.
- `audit` compares direct allows in the modeled single-call evaluator. `trace replay` compares recorded pre-decision inputs and reports legacy or withheld records as unreplayable.
