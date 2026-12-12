//! Fetching a job's pinned source into a fresh workspace.
//!
//! The commit is fetched by SHA and checked out detached, then `HEAD` is compared with the pin:
//! a remote that serves a different object than the one asked for is a hard failure, not a
//! silent substitution. The fetch is `--depth 1` of exactly that commit.
//!
//! Git is run hostile-input-safe: no terminal prompts, no global or system config, hooks
//! disabled, `https` as the only transport, submodules and LFS filters never touched. A checkout
//! executes none of the repository's code.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use runner_protocol::SourceSpec;
use tokio::process::Command;

/// Upper bound on a whole checkout.
pub const CHECKOUT_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, thiserror::Error)]
pub enum CheckoutError {
    #[error("invalid source: {0}")]
    Invalid(String),
    #[error("failed to spawn git: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("git {step} failed: {stderr}")]
    Git { step: &'static str, stderr: String },
    #[error("checkout timed out after {0:?}")]
    Timeout(Duration),
    #[error("remote served {got} for pinned commit {want}")]
    CommitMismatch { want: String, got: String },
}

/// Test-only knob: also allow the `file` transport so tests can use a local repository. The
/// production path ([`checkout`]) never sets it.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckoutOptions {
    pub allow_file_transport: bool,
}

fn git(dir: &Path, opts: CheckoutOptions) -> Command {
    let mut c = Command::new("git");
    c.current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", "/nonexistent")
        .stdin(Stdio::null())
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.allow=never",
        ])
        .args(["-c", "protocol.https.allow=always"]);
    if opts.allow_file_transport {
        c.args(["-c", "protocol.file.allow=always"]);
    }
    c
}

async fn step(
    dir: &Path,
    opts: CheckoutOptions,
    name: &'static str,
    args: &[&str],
) -> Result<String, CheckoutError> {
    let out = git(dir, opts)
        .args(args)
        .output()
        .await
        .map_err(CheckoutError::Spawn)?;
    if !out.status.success() {
        return Err(CheckoutError::Git {
            step: name,
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Fetch `spec` into the existing, empty directory `dest` over `https`.
pub async fn checkout(spec: &SourceSpec, dest: &Path) -> Result<(), CheckoutError> {
    checkout_with(spec, dest, CheckoutOptions::default()).await
}

/// [`checkout`] with explicit options.
pub async fn checkout_with(
    spec: &SourceSpec,
    dest: &Path,
    opts: CheckoutOptions,
) -> Result<(), CheckoutError> {
    if !opts.allow_file_transport {
        spec.validate()
            .map_err(|e| CheckoutError::Invalid(e.to_string()))?;
    } else if spec.commit.len() != 40 {
        return Err(CheckoutError::Invalid("commit must be 40 hex".into()));
    }
    let run = async {
        step(dest, opts, "init", &["init", "-q"]).await?;
        step(
            dest,
            opts,
            "remote add",
            &["remote", "add", "origin", &spec.repo_url],
        )
        .await?;
        step(
            dest,
            opts,
            "fetch",
            &[
                "fetch",
                "-q",
                "--depth",
                "1",
                "--no-tags",
                "--no-recurse-submodules",
                "origin",
                &spec.commit,
            ],
        )
        .await?;
        step(
            dest,
            opts,
            "checkout",
            &[
                "-c",
                "advice.detachedHead=false",
                "checkout",
                "-q",
                "--detach",
                "FETCH_HEAD",
            ],
        )
        .await?;
        let head = step(dest, opts, "rev-parse", &["rev-parse", "HEAD"]).await?;
        if head != spec.commit {
            return Err(CheckoutError::CommitMismatch {
                want: spec.commit.clone(),
                got: head,
            });
        }
        Ok(())
    };
    tokio::time::timeout(CHECKOUT_TIMEOUT, run)
        .await
        .map_err(|_| CheckoutError::Timeout(CHECKOUT_TIMEOUT))?
}

/// Check `spec` out into a new temporary directory and return it; the directory is deleted when
/// the returned handle is dropped. With `world_writable`, the tree is opened to every user
/// (`chmod -R a+rwX`) so a container running as a different uid (the executors use 65534) can
/// write build output into it. The directory is ephemeral and its parent is the runner's temp
/// dir, so this widens access to one job's own checkout and nothing else.
pub async fn checkout_to_tempdir(
    spec: &SourceSpec,
    world_writable: bool,
) -> Result<tempfile::TempDir, CheckoutError> {
    let dir = tempfile::Builder::new()
        .prefix("lore-ws-")
        .tempdir()
        .map_err(CheckoutError::Spawn)?;
    checkout(spec, dir.path()).await?;
    if world_writable {
        let status = Command::new("chmod")
            .args(["-R", "a+rwX"])
            .arg(dir.path())
            .status()
            .await
            .map_err(CheckoutError::Spawn)?;
        if !status.success() {
            return Err(CheckoutError::Git {
                step: "chmod",
                stderr: "chmod -R a+rwX failed".into(),
            });
        }
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use std::process::Command as StdCommand;

    use super::*;

    fn git_sync(dir: &Path, args: &[&str]) -> String {
        let out = StdCommand::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .args(["-c", "uploadpack.allowAnySHA1InWant=true"])
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// A local repository with two commits, returning (dir, first_commit, second_commit).
    fn fixture() -> (tempfile::TempDir, String, String) {
        let d = tempfile::tempdir().expect("tempdir");
        git_sync(d.path(), &["init", "-q", "-b", "main"]);
        git_sync(
            d.path(),
            &["config", "uploadpack.allowAnySHA1InWant", "true"],
        );
        std::fs::write(d.path().join("a.txt"), "one").expect("write");
        git_sync(d.path(), &["add", "."]);
        git_sync(d.path(), &["commit", "-q", "-m", "one"]);
        let first = git_sync(d.path(), &["rev-parse", "HEAD"]);
        std::fs::create_dir_all(d.path().join("app")).expect("mkdir");
        std::fs::write(d.path().join("app/b.txt"), "two").expect("write");
        git_sync(d.path(), &["add", "."]);
        git_sync(d.path(), &["commit", "-q", "-m", "two"]);
        let second = git_sync(d.path(), &["rev-parse", "HEAD"]);
        (d, first, second)
    }

    fn spec(url: &str, commit: &str) -> SourceSpec {
        SourceSpec {
            repo_url: url.to_string(),
            commit: commit.to_string(),
            subdir: String::new(),
        }
    }

    const FILE_OK: CheckoutOptions = CheckoutOptions {
        allow_file_transport: true,
    };

    #[tokio::test]
    async fn checks_out_exactly_the_pinned_commit_not_the_branch_tip() {
        let (repo, first, _second) = fixture();
        let dest = tempfile::tempdir().expect("tempdir");
        let url = format!("file://{}", repo.path().display());
        checkout_with(&spec(&url, &first), dest.path(), FILE_OK)
            .await
            .expect("checkout");
        assert_eq!(
            std::fs::read_to_string(dest.path().join("a.txt")).expect("a.txt"),
            "one"
        );
        assert!(
            !dest.path().join("app").exists(),
            "the second commit's files must not be present"
        );
        assert_eq!(git_sync(dest.path(), &["rev-parse", "HEAD"]), first);
    }

    #[tokio::test]
    async fn a_commit_the_remote_does_not_have_fails_instead_of_falling_back() {
        let (repo, _first, _second) = fixture();
        let dest = tempfile::tempdir().expect("tempdir");
        let url = format!("file://{}", repo.path().display());
        let r = checkout_with(&spec(&url, &"f".repeat(40)), dest.path(), FILE_OK).await;
        assert!(
            matches!(r, Err(CheckoutError::Git { step: "fetch", .. })),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn the_file_transport_is_refused_in_production_mode() {
        let (repo, first, _second) = fixture();
        let dest = tempfile::tempdir().expect("tempdir");
        let url = format!("file://{}", repo.path().display());
        // `checkout` validates first: a non-https remote never reaches git.
        let r = checkout(&spec(&url, &first), dest.path()).await;
        assert!(matches!(r, Err(CheckoutError::Invalid(_))), "{r:?}");
    }

    #[tokio::test]
    async fn even_if_validation_were_bypassed_git_itself_refuses_file() {
        let (repo, first, _second) = fixture();
        let dest = tempfile::tempdir().expect("tempdir");
        let url = format!("file://{}", repo.path().display());
        // Same call as the test-only path but with the transport NOT allowed: git must refuse.
        let opts = CheckoutOptions {
            allow_file_transport: false,
        };
        step(dest.path(), opts, "init", &["init", "-q"])
            .await
            .expect("init");
        step(
            dest.path(),
            opts,
            "remote add",
            &["remote", "add", "origin", &url],
        )
        .await
        .expect("add");
        let r = step(
            dest.path(),
            opts,
            "fetch",
            &["fetch", "--depth", "1", "origin", &first],
        )
        .await;
        assert!(r.is_err(), "protocol.allow=never must block file://");
    }
}
