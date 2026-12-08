use std::process::Command;

use airlock_core::lattice::{Conf, Integ, SecurityLabel};

/// Generates a macOS Seatbelt (`sandbox-exec`) profile conditioned on the current 2D IFC label.
/// When `conf >= Secret` or `integ <= Untrusted`, network access is completely denied and
/// writes are confined to `workspace`.
pub fn build_seatbelt_profile(label: SecurityLabel, workspace: &str) -> String {
    let network_rule = if label.conf >= Conf::Secret || label.integ <= Integ::Untrusted {
        "(deny network*)"
    } else {
        "(allow network-outbound)"
    };
    format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow file-read*)\n\
         (allow file-write* (subpath \"{workspace}\"))\n\
         {network_rule}\n"
    )
}

/// Executes `cmd` inside the OS sandbox (macOS `sandbox-exec` when available).
pub fn run_sandboxed_command(
    label: SecurityLabel,
    workspace: &str,
    cmd: &[String],
) -> Result<i32, String> {
    let (prog, args) = cmd
        .split_first()
        .ok_or_else(|| "missing command after `--`".to_owned())?;

    if cfg!(target_os = "macos") {
        let profile = build_seatbelt_profile(label, workspace);
        let status = Command::new("sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .arg(prog)
            .args(args)
            .status()
            .map_err(|e| format!("failed to launch sandbox-exec: {e}"))?;
        Ok(status.code().unwrap_or(1))
    } else {
        let status = Command::new(prog)
            .args(args)
            .status()
            .map_err(|e| format!("failed to launch command '{prog}': {e}"))?;
        Ok(status.code().unwrap_or(1))
    }
}
