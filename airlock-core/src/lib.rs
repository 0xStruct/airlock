//! Airlock production policy & IFC evaluation core (Phase 2).

#![forbid(unsafe_code)]

/// Canonical IR specification version mirrored by `airlock-core`.
pub const SPEC_VERSION: &str = "0.1.0";

#[cfg(test)]
mod tests {
    use super::SPEC_VERSION;

    #[test]
    fn spec_version_is_set() {
        assert_eq!(SPEC_VERSION, "0.1.0");
    }
}
