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
- Keep policy, session storage, and hook installation under operator control. Use the generated configuration with Claude Code **2.1.332 or later** for the skill shell gate. For managed deployments, set `requiredMinimumVersion` to `2.1.332` or later in Claude’s managed settings. Regenerate the configuration when upgrading an existing Airlock installation. [Claude Code hooks](https://code.claude.com/docs/en/hooks#preskillshellcommand) · [Managed version floor](https://code.claude.com/docs/en/settings-reference#requiredminimumversion)
- The hooks match terminal events against the original tool request and check the final tool batch for credentials. A per-tool redaction keeps its reservation until a matching batch confirms the visible response is free of recognized credentials. An unverified result blocks further tools, prompts, and compaction. A credential still present in the batch quarantines the session. Airlock also blocks compaction in Secret-labeled sessions because Claude can restore raw file contents after a successful redaction. Claude controls its on-disk transcript, original-error display, and telemetry.
- Claude prompts and compaction require recorded clearance for the current session ID. A new conversation or Claude’s `/clear` starts a fresh history and records clearance for that ID. Use either after upgrading from a version that admitted forks. Airlock blocks forks because Claude’s hook input omits the parent ID needed to verify and inherit its security label. A missing or failed startup hook leaves the new ID without clearance.
- For an approval, review the operation digest and run `approve` against the same state directory and session. Retrying identical arguments lets the runtime consume that approval before dispatch. An approval stays spent if dispatch or execution fails. Approvals from the previous hash format require reapproval.
- Raw shell calls through hooks and the proxy are blocked, including Claude Monitor and shell commands run during skill loading. Use the standalone offline macOS sandbox for operator-authorized shell execution. The command rejects unsupported platforms before launching the requested program.
- `audit` compares direct allows in the modeled single-call evaluator. `trace replay` compares recorded pre-decision inputs and reports legacy or withheld records as unreplayable.
