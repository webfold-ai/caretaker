/// Production checkouts and managed runners require a signed proposal.
pub fn fleet_managed(dir: &std::path::Path) -> bool {
    if std::path::Path::new("/etc/fleetsec").try_exists().unwrap_or(true) {
        return true;
    }
    let Ok(out) = std::process::Command::new("git")
        .current_dir(dir)
        .args(["remote", "get-url", "--push", "--all", "origin"])
        .output()
    else {
        return true;
    };
    let url = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    url.contains("webfold-ai/") || url.contains("tasmanian-cloud/")
}
fn guard(dir: &std::path::Path, args: &[&str]) -> Result<(), String> {
    let ok = std::process::Command::new("/usr/local/bin/fleet-commit-guard")
        .current_dir(dir)
        .args(args)
        .status()
        .map_err(|e| e.to_string())?;
    if !ok.success() {
        return Err("fleet signing policy refused operation".into());
    }
    Ok(())
}

/// Run the exact maintenance commit with mandatory signing, then check the resulting range.
pub fn signed_commit(dir: &std::path::Path, args: &[&str]) -> Result<String, String> {
    guard(dir, &["preflight"])?;
    let status = std::process::Command::new("git")
        .current_dir(dir)
        .args(["commit", "-S"])
        .args(args)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("signed commit failed".into());
    }
    guard(dir, &["check", "HEAD"])?;
    Ok(String::new())
}
