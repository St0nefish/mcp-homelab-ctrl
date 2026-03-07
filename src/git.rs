use std::path::Path;
use std::process::Command;

use crate::error::DeployerError;

pub fn tree_changed(
    path: &str,
    from_sha: &str,
    to_sha: &str,
    cwd: Option<&Path>,
) -> Result<bool, DeployerError> {
    let mut cmd = Command::new("git");
    cmd.args(["diff", "--quiet", from_sha, to_sha, "--", path]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    match cmd.output() {
        Ok(output) => match output.status.code() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            Some(code) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(DeployerError::Git(format!(
                    "git diff failed with exit code {code}: {stderr}"
                )))
            }
            None => Err(DeployerError::Git("git diff killed by signal".into())),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(DeployerError::Git("git command not found".into()))
        }
        Err(e) => Err(DeployerError::Git(format!("git diff failed: {e}"))),
    }
}

pub fn get_current_sha(cwd: Option<&Path>) -> Result<String, DeployerError> {
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", "HEAD"]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .map_err(|e| DeployerError::Git(format!("Failed to run git: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployerError::Git(format!(
            "Failed to get current SHA: {stderr}"
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn get_parent_sha(sha: &str, cwd: Option<&Path>) -> Result<Option<String>, DeployerError> {
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", &format!("{sha}^")]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .map_err(|e| DeployerError::Git(format!("Failed to run git: {e}")))?;

    if output.status.success() {
        Ok(Some(
            String::from_utf8_lossy(&output.stdout).trim().to_string(),
        ))
    } else {
        Ok(None)
    }
}

pub fn get_changed_files(
    from_sha: &str,
    to_sha: &str,
    cwd: Option<&Path>,
) -> Result<Vec<String>, DeployerError> {
    let mut cmd = Command::new("git");
    cmd.args(["diff", "--name-only", from_sha, to_sha]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .map_err(|e| DeployerError::Git(format!("git diff --name-only failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployerError::Git(format!(
            "git diff --name-only failed: {stderr}"
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .trim()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect())
}

pub fn checkout_path(sha: &str, path: &str, cwd: Option<&Path>) -> Result<(), DeployerError> {
    let mut cmd = Command::new("git");
    cmd.args(["checkout", sha, "--", path]);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let output = cmd
        .output()
        .map_err(|e| DeployerError::Git(format!("git checkout failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeployerError::Git(format!("git checkout failed: {stderr}")));
    }

    Ok(())
}
