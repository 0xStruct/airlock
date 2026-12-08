use std::path::Path;
use std::process::Command;

use airlock_core::lattice::{Conf, Integ, SecurityLabel};

/// Static Seatbelt profile. Paths are passed to Seatbelt as parameters.
fn seatbelt_profile() -> &'static str {
    r#"(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow sysctl-read)
(allow file-read* (literal "/"))
(allow file-read* (subpath (param "WORKSPACE")))
(allow file-read* (subpath "/System") (subpath "/usr") (subpath "/bin")
                  (subpath "/Library/Apple") (subpath "/opt/homebrew")
                  (literal "/dev/null") (literal "/dev/urandom"))
(allow file-write* (subpath (param "WORKSPACE")) (literal "/dev/null"))
(deny file-read* file-write* (subpath (param "AIRLOCK_STATE")))
(deny network*)
"#
}

/// Executes an offline, workspace-confined shell command on macOS.
pub fn run_sandboxed_command(
    label: SecurityLabel,
    workspace: &str,
    state_root: &Path,
    cmd: &[String],
) -> Result<i32, String> {
    if !cfg!(target_os = "macos") {
        return Err("Airlock has no OS sandbox backend for this platform".to_owned());
    }
    if !label.can_flow_to_sink(SecurityLabel {
        conf: Conf::Internal,
        integ: Integ::Trusted,
    }) {
        return Err("session label does not permit writing to a trusted workspace".to_owned());
    }
    let (program, args) = cmd
        .split_first()
        .ok_or_else(|| "missing command after `--`".to_owned())?;
    let workspace = std::fs::canonicalize(workspace)
        .map_err(|e| format!("failed to resolve workspace: {e}"))?;
    let state_root = std::fs::canonicalize(state_root)
        .map_err(|e| format!("failed to resolve Airlock state: {e}"))?;
    if !workspace.is_dir() || workspace.parent().is_none() || workspace.starts_with(&state_root) {
        return Err(
            "sandbox requires a workspace directory separate from Airlock state".to_owned(),
        );
    }
    let workspace_param = format!(
        "WORKSPACE={}",
        workspace.to_str().ok_or("invalid workspace path")?
    );
    let state_param = format!(
        "AIRLOCK_STATE={}",
        state_root.to_str().ok_or("invalid Airlock state path")?
    );

    let status = Command::new("/usr/bin/sandbox-exec")
        .args([
            "-D",
            &workspace_param,
            "-D",
            &state_param,
            "-p",
            seatbelt_profile(),
        ])
        .arg(program)
        .args(args)
        .current_dir(&workspace)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
        .status()
        .map_err(|e| format!("failed to launch sandbox-exec: {e}"))?;
    Ok(status.code().unwrap_or(1))
}
