# Airlock Threat Model and Trusted Computing Base

## Security goals

1. **Confidentiality.** A session that receives sensitive data cannot write to lower-clearance sinks through mediated calls without a valid declassification approval.
2. **Integrity.** A session that receives untrusted data cannot write to higher-integrity sinks through mediated calls without a valid endorsement.
3. **Delegation.** The evaluator bounds subagent capability and depth.
4. **Single-use approval.** The runtime persists consumption under a per-session lock before dispatch. An approval is bound to the session, tool surface, resource, and operation arguments.

## Verification boundary

| Layer | Assurance | Location |
|---|---|---|
| Policy and information-flow semantics | Lean proofs over classified, ordered calls | `airlock-spec/Airlock/Thm/` |
| Rust evaluator and validator | Differential tests against the Lean oracle | `airlock-diff/src/lib.rs` |
| Policy auditing | Rust enumeration of modeled single-call inputs. Lean also emits SMT-LIB2 for separate analysis. | `airlock-core/src/audit.rs` and `Airlock/SymCC/` |
| Runtime and sandbox | Integration tests for MCP, hook payloads, concurrent approvals, and platform-specific shell enforcement | `airlock-runtime/tests/` |

## Runtime assumptions

- **Tool mapping and upstream trust.** Classification relies on accurate tool names, arguments, and resource labels. The operator configures a trusted stdio MCP server and prevents access outside the mediated client. Server launch and discovery metadata are trusted. Raw shell execution through the proxy and hooks is blocked.
- **Tool results.** The proxy correlates responses and accepts supported text and structured content. Secret detection recognizes known credential patterns. It supplements resource labels. Claude hooks require a host that honors failure blocking and output replacement. The host can still capture original tool errors and telemetry.
- **OS isolation.** The standalone macOS shell launcher confines writes to the selected workspace, protects the state directory, and denies network access. Unsupported platforms fail closed. Keep policy and hook configuration outside the agent's write access.
- **Trusted state.** The operator controls the executable, policy files, state directory, session identifiers, and approval command. File locks coordinate cooperating processes. The state directory must be protected from direct agent access and kept on a filesystem that supports locking and atomic rename.
- **Audit data.** Replay uses sanitized evaluator inputs. Command payloads and known sensitive identifiers are withheld. Protect audit files because they can still contain resource names and session activity.
