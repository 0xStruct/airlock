//! Airlock runtime CLI (MCP proxy, harness hooks, HITL approvals, OS sandbox bridge).

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

use std::io::Read;
use std::path::PathBuf;

use airlock_core::audit::{AuditOutcome, audit_disjoint, audit_exfil, audit_implies};
use airlock_core::lattice::{Conf, Integ, SecurityLabel};
use airlock_core::types::ApprovalScope;
use airlock_runtime::hook::{HookHarness, HookPhase, handle_hook_json};
use airlock_runtime::mcp_proxy::run_stdio_proxy;
use airlock_runtime::ops::{PolicyProfile, init_workspace_with_state, replay_audit_log};
use airlock_runtime::sandbox::run_sandboxed_command;
use airlock_runtime::store::{SessionStore, all_default_caps, load_policies_from_path};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::Value;

#[derive(Parser)]
#[command(name = "airlock", version = airlock_core::SPEC_VERSION)]
#[command(about = "Verification-guided policy & IFC enforcement runtime for AI agents")]
struct Cli {
    #[arg(
        long,
        global = true,
        help = "Directory for session state and audit.jsonl"
    )]
    state_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum HarnessArg {
    Claude,
    Codex,
}

#[derive(Clone, Copy, ValueEnum)]
enum PhaseArg {
    Pre,
    Post,
    Failed,
    Denied,
    Batch,
    Guard,
}

#[derive(Clone, Copy, ValueEnum)]
enum ScopeArg {
    Declassify,
    Endorse,
    Both,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Check whether Secret can flow to a Public sink without declassification
    Exfil {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Check for new direct allows over the modeled pre-evaluation domain
    Implies {
        #[arg(long)]
        old: PathBuf,
        #[arg(long)]
        new: PathBuf,
    },
    /// Check whether two policy sets can allow the same modeled request
    Disjoint {
        #[arg(long)]
        p1: PathBuf,
        #[arg(long)]
        p2: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ProfileArg {
    CodingStrict,
    CodingBalanced,
    PrReviewerReadonly,
    ResearchQuarantined,
}

#[derive(Subcommand)]
enum TraceCommand {
    /// Re-evaluate a recorded audit.jsonl session against an updated policy
    Replay {
        #[arg(long)]
        audit: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, default_value = ".")]
        workspace: String,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Run a transparent stdio MCP proxy enforcing Airlock policies and IFC taint tracking
    McpProxy {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, default_value = "default-mcp")]
        session: String,
        #[arg(long, default_value = ".")]
        workspace: String,
        #[arg(last = true, required = true)]
        upstream: Vec<String>,
    },
    /// Evaluate a Claude Code or Codex CLI hook payload from stdin
    Hook {
        #[arg(long, value_enum, default_value_t = HarnessArg::Claude)]
        harness: HarnessArg,
        #[arg(long, value_enum, default_value_t = PhaseArg::Pre)]
        phase: PhaseArg,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, default_value = ".")]
        workspace: String,
    },
    /// Mint a single-use, action-hash-bound HITL approval token
    Approve {
        #[arg(long)]
        session: String,
        #[arg(long)]
        action_hash: String,
        #[arg(long, value_enum, default_value_t = ScopeArg::Both)]
        scope: ScopeArg,
    },
    /// Run an offline shell command under the macOS sandbox
    Sandbox {
        #[arg(long, default_value = "default-session")]
        session: String,
        #[arg(long, default_value = ".")]
        workspace: String,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Inspect the current IFC label and approvals for a session
    Status {
        #[arg(long, default_value = "default-session")]
        session: String,
    },
    /// Statically audit policies for exfiltration freedom, refinement, or disjointness
    Audit {
        #[command(subcommand)]
        sub: AuditCommand,
    },
    /// Initialize airlock.policy and Claude hook config from a starter profile
    Init {
        #[arg(long, value_enum, default_value_t = ProfileArg::CodingStrict)]
        profile: ProfileArg,
        #[arg(long, default_value = ".")]
        out: PathBuf,
    },
    /// Inspect and replay recorded audit.jsonl traces
    Trace {
        #[command(subcommand)]
        sub: TraceCommand,
    },
}

fn main() {
    let cli = Cli::parse();
    let blocking_hook = matches!(
        &cli.command,
        Commands::Hook {
            harness: HarnessArg::Claude,
            phase: PhaseArg::Pre | PhaseArg::Batch | PhaseArg::Guard,
            ..
        }
    );
    let error_status = if blocking_hook { 2 } else { 1 };
    let state_dir = cli.state_dir.unwrap_or_else(SessionStore::default_root);
    let store = match SessionStore::new(state_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("airlock error: {e}");
            std::process::exit(error_status);
        }
    };

    let res = match cli.command {
        Commands::McpProxy {
            policy,
            session,
            workspace,
            upstream,
        } => load_policies_from_path(&policy)
            .and_then(|pols| run_stdio_proxy(&store, &pols, &session, &workspace, &upstream)),
        Commands::Hook {
            harness,
            phase,
            policy,
            workspace,
        } => {
            let mut raw = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
                eprintln!("airlock hook read error: {e}");
                std::process::exit(error_status);
            }
            let payload: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("airlock hook invalid JSON: {e}");
                    std::process::exit(error_status);
                }
            };
            let h = match harness {
                HarnessArg::Claude => HookHarness::Claude,
                HarnessArg::Codex => HookHarness::Codex,
            };
            let p = match phase {
                PhaseArg::Pre => HookPhase::Pre,
                PhaseArg::Post => HookPhase::Post,
                PhaseArg::Failed => HookPhase::Failed,
                PhaseArg::Denied => HookPhase::Denied,
                PhaseArg::Batch => HookPhase::Batch,
                PhaseArg::Guard => HookPhase::Guard,
            };
            let policies = if p == HookPhase::Pre {
                load_policies_from_path(&policy)
            } else {
                // Results are tied to a stored authorization, even across policy reloads.
                Ok(Vec::new())
            };
            policies
                .and_then(|pols| handle_hook_json(&store, &pols, h, p, &workspace, &payload))
                .and_then(|out| {
                    if p == HookPhase::Guard && out.as_object().is_some_and(|out| out.is_empty()) {
                        return Ok(());
                    }
                    let s = serde_json::to_string(&out)
                        .map_err(|e| format!("JSON encode error: {e}"))?;
                    println!("{s}");
                    Ok(())
                })
        }
        Commands::Approve {
            session,
            action_hash,
            scope,
        } => {
            let sc = match scope {
                ScopeArg::Declassify => ApprovalScope::Declassify,
                ScopeArg::Endorse => ApprovalScope::Endorse,
                ScopeArg::Both => ApprovalScope::Both,
            };
            store
                .mint_approval(
                    &session,
                    &action_hash,
                    sc,
                    SecurityLabel {
                        conf: Conf::Public,
                        integ: Integ::Trusted,
                    },
                )
                .and_then(|tok| {
                    let s = serde_json::to_string_pretty(&tok)
                        .map_err(|e| format!("JSON encode error: {e}"))?;
                    println!("{s}");
                    Ok(())
                })
        }
        Commands::Sandbox {
            session,
            workspace,
            cmd,
        } => store
            .load_or_init(&session, "local-user", all_default_caps())
            .and_then(|st| run_sandboxed_command(st.label, &workspace, store.root(), &cmd))
            .map(|code| {
                if code != 0 {
                    std::process::exit(code);
                }
            }),
        Commands::Status { session } => store
            .load_or_init(&session, "local-user", all_default_caps())
            .and_then(|st| {
                let s = serde_json::to_string_pretty(&st)
                    .map_err(|e| format!("JSON encode error: {e}"))?;
                println!("{s}");
                Ok(())
            }),
        Commands::Audit { sub } => match sub {
            AuditCommand::Exfil { policy } => load_policies_from_path(&policy).and_then(|pols| {
                let out = audit_exfil(&pols);
                print_audit_outcome(&out)
            }),
            AuditCommand::Implies { old, new } => {
                load_policies_from_path(&old).and_then(|old_pol| {
                    load_policies_from_path(&new).and_then(|new_pol| {
                        let out = audit_implies(&old_pol, &new_pol);
                        print_audit_outcome(&out)
                    })
                })
            }
            AuditCommand::Disjoint { p1, p2 } => load_policies_from_path(&p1).and_then(|pol1| {
                load_policies_from_path(&p2).and_then(|pol2| {
                    let out = audit_disjoint(&pol1, &pol2);
                    print_audit_outcome(&out)
                })
            }),
        },
        Commands::Init { profile, out } => {
            let p = match profile {
                ProfileArg::CodingStrict => PolicyProfile::CodingStrict,
                ProfileArg::CodingBalanced => PolicyProfile::CodingBalanced,
                ProfileArg::PrReviewerReadonly => PolicyProfile::PrReviewerReadonly,
                ProfileArg::ResearchQuarantined => PolicyProfile::ResearchQuarantined,
            };
            init_workspace_with_state(p, &out, store.root()).map(|()| {
                println!(
                    "Initialized Airlock profile '{}' in {}",
                    p.name(),
                    out.display()
                );
            })
        }
        Commands::Trace { sub } => match sub {
            TraceCommand::Replay {
                audit,
                policy,
                workspace,
            } => load_policies_from_path(&policy)
                .and_then(|pols| replay_audit_log(&audit, &pols, &workspace))
                .and_then(|summary| {
                    let s = serde_json::to_string_pretty(&summary)
                        .map_err(|e| format!("JSON encode error: {e}"))?;
                    println!("{s}");
                    Ok(())
                }),
        },
    };

    if let Err(e) = res {
        eprintln!("airlock error: {e}");
        std::process::exit(error_status);
    }
}

fn print_audit_outcome(out: &AuditOutcome) -> Result<(), String> {
    match out {
        AuditOutcome::Unsat => {
            println!("UNSAT (no counterexample in the modeled single-call authorization domain)");
            Ok(())
        }
        AuditOutcome::Sat(cx) => {
            let s =
                serde_json::to_string_pretty(cx).map_err(|e| format!("JSON encode error: {e}"))?;
            println!("SAT (counterexample found):\n{s}");
            Err("audit property violated".to_owned())
        }
    }
}
