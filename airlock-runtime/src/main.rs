//! Airlock runtime CLI (MCP proxy, harness hooks, HITL approvals, OS sandbox bridge).

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

use std::io::Read;
use std::path::PathBuf;

use airlock_core::lattice::{Conf, Integ, SecurityLabel};
use airlock_core::types::ApprovalScope;
use airlock_runtime::hook::{HookHarness, HookPhase, handle_hook_json};
use airlock_runtime::mcp_proxy::run_stdio_proxy;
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
}

#[derive(Clone, Copy, ValueEnum)]
enum ScopeArg {
    Declassify,
    Endorse,
    Both,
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
    /// Run a shell command under an OS sandbox conditioned on session taint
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
}

fn main() {
    let cli = Cli::parse();
    let state_dir = cli.state_dir.unwrap_or_else(SessionStore::default_root);
    let store = match SessionStore::new(state_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("airlock error: {e}");
            std::process::exit(1);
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
                std::process::exit(1);
            }
            let payload: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("airlock hook invalid JSON: {e}");
                    std::process::exit(1);
                }
            };
            let h = match harness {
                HarnessArg::Claude => HookHarness::Claude,
                HarnessArg::Codex => HookHarness::Codex,
            };
            let p = match phase {
                PhaseArg::Pre => HookPhase::Pre,
                PhaseArg::Post => HookPhase::Post,
            };
            load_policies_from_path(&policy)
                .and_then(|pols| handle_hook_json(&store, &pols, h, p, &workspace, &payload))
                .and_then(|out| {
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
            .and_then(|st| run_sandboxed_command(st.label, &workspace, &cmd))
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
    };

    if let Err(e) = res {
        eprintln!("airlock error: {e}");
        std::process::exit(1);
    }
}
