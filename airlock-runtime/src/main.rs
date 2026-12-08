//! Airlock runtime CLI (MCP proxy, harness hooks, OS sandbox bridge).
//! Populated in Phase 3.

#![forbid(unsafe_code)]

fn main() {
    println!("airlock {}", airlock_core::SPEC_VERSION);
}
