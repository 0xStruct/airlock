# Airlock Threat Model & Trusted Computing Base (TCB)

## 1. Security Goals

Airlock protects autonomous AI agent sessions against:
1. **Secret Exfiltration (Confidentiality):** An agent that reads sensitive data (`.env`, `~/.ssh`, API keys) must not transmit it to external sinks (`NetRequest`, public `McpCall`, `ShellExec` network).
2. **Indirect Prompt-Injection Control Hijacking (Integrity):** An agent that ingests untrusted external data (webpages, third-party repos, PR comments) must not execute high-integrity side effects (`ShellExec`, `FsWrite`) without explicit human endorsement.
3. **Delegation Privilege Escalation (OWASP ASI03):** Spawned subagents cannot exceed parent capabilities or bounded delegation depth.
4. **Approval Token Replay:** Single-use HITL `ApprovalToken`s are bound to `(nonce, action_hash)` and invalidated immediately upon use.

## 2. Verification Boundary

| Layer | Assurance Method | Location |
| :--- | :--- | :--- |
| **Policy & 2D IFC Semantics** | Mechanically proved in Lean 4 (zero `sorry`s, standard axioms only) | `airlock-spec/Airlock/Thm/` |
| **Rust Evaluator & Validator** | Continuously differentially fuzzed against compiled `airlock-oracle` | `airlock-diff/src/lib.rs` |
| **Static Policy Auditing** | Lean-verified SMT-LIB2 encoding (`Airlock.SymCC`) + exact finite-domain checker | `airlock-core/src/audit.rs` |
| **Runtime Adapters & OS Sandbox** | Integration + adversarial E2E tests | `airlock-runtime/tests/` |

## 3. Trusted Computing Base (TCB) Assumptions

The formal proofs in `airlock-spec` hold under the following TCB assumptions on `airlock-runtime`:
1. **Honest Classification:** `classifier.rs` accurately tags tool calls as `is_source` / `is_sink` and resolves symlinks via `canonicalize_path` before policy evaluation.
2. **OS Sandbox Enforcement:** For arbitrary `ShellExec`, `sandbox.rs` relies on macOS Seatbelt (`sandbox-exec`) or Linux Landlock/Bubblewrap to enforce network denial and workspace write confinement at the kernel boundary.
3. **Secret Detection:** `detect_secrets` catches known credential prefixes; unknown secret formats rely on path-based classification (e.g., `.env`, `.ssh`, `credentials`).
4. **Host Integrity:** The user's local filesystem outside the agent session (including `~/.airlock/sessions/` and `airlock.policy`) is trusted and not writable by the untrusted agent.
