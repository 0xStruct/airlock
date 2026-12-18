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

- **Tool mapping and upstream trust.** Classification relies on accurate tool names, arguments, and resource labels. For file operations, the runtime resolves existing parent directories and denies ambiguous paths. The host or upstream opens the path after authorization and must prevent concurrent path substitution if the filesystem is writable by another actor. The operator configures a trusted stdio MCP server and prevents access outside the mediated client. Server launch and discovery metadata are trusted. Raw shell execution through the proxy and hooks is blocked.
- **Tool results.** The proxy correlates responses and accepts supported text and structured content. Secret detection recognizes known credential patterns. It supplements resource labels. Claude hooks require version 2.1.332 or later for skill shell mediation and a host that honors failure blocking and output replacement. A per-tool redaction keeps its reservation until the matching batch confirms the visible response. The batch is also checked independently of reservation state. A detected credential quarantines the session, and compaction is blocked for Secret-labeled sessions to prevent Claude from restoring raw file contents. The host controls transcript storage, original-error display, and telemetry.
- **Claude history admission.** The blocking prompt and compaction hooks require a durable clearance from a new conversation or `/clear`. Airlock denies forks because Claude does not identify the parent in its hook input. Clearance for a fresh ID leaves earlier quarantine records intact.
- **OS isolation.** The standalone macOS shell launcher confines writes to the selected workspace, protects the state directory, and denies network access. Unsupported platforms fail closed. Keep policy and hook configuration outside the agent's write access.
- **Trusted state.** The operator controls the executable, policy files, state directory, session identifiers, and approval command. File locks coordinate cooperating processes. The state directory must be protected from direct agent access and kept on a filesystem that supports locking and atomic rename.
- **Audit data.** Replay uses sanitized evaluator inputs. Command payloads and known sensitive identifiers are withheld. Protect audit files because they can still contain resource names and session activity.
