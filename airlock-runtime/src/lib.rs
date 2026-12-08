//! Airlock runtime library (MCP proxy, harness hooks, HITL approvals, OS sandbox bridge).

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod classifier;
pub mod hook;
pub mod mcp_proxy;
pub mod ops;
pub mod sandbox;
pub mod store;
