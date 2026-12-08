//! Differential randomized testing harness comparing `airlock-oracle` (Lean 4)
//! against `airlock-core` (Rust). Populated in Phase 2.

#![forbid(unsafe_code)]

/// Returns the expected IR version for differential verification.
pub fn target_spec_version() -> &'static str {
    airlock_core::SPEC_VERSION
}

#[cfg(test)]
mod tests {
    use super::target_spec_version;

    #[test]
    fn targets_core_spec_version() {
        assert_eq!(target_spec_version(), "0.1.0");
    }
}
