//! `caretakerctl token` - the mint/refresh seam for the managed GitHub App
//! installation-token slot.
//!
//! The credential is the same process environment caretakerd already reads
//! (`CARETAKER_GITHUB_APP_ID`, `CARETAKER_GITHUB_INSTALLATION_ID`,
//! `CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM`). The token is written to a named
//! 0400 slot for a third-party console; it is never printed. The contract is
//! `docs/github-token-slot.md`.

use std::path::PathBuf;
use std::time::Duration as StdDuration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use clap::Subcommand;
use serde::Serialize;

use caretaker_forge_github::{
    check_token_slot, write_token_slot, GitHubAppCredential, SlotReceipt, SlotTarget,
};

/// Default refresh interval: half of GitHub's one-hour installation-token
/// lifetime.
const DEFAULT_INTERVAL_SECS: u64 = 1800;

#[derive(Debug, Subcommand)]
pub enum TokenCmd {
    /// Verify an enrolled review installation against independent pins. Never export a token.
    VerifyReview {
        #[arg(long)]
        app_id: u64,
        #[arg(long)]
        installation_id: u64,
        #[arg(long)]
        repository_id: u64,
        #[arg(long)]
        repository: String,
        #[arg(long)]
        base: String,
        #[arg(long)]
        base_sha: String,
    },
    /// Mint one installation token and write it to the slot.
    Mint {
        /// Console label this slot serves (a name, never a credential).
        #[arg(long, value_parser = parse_console)]
        console: String,
        /// Absolute slot path.
        #[arg(long)]
        slot: PathBuf,
        /// Owner the slot is written for, `uid:gid`.
        #[arg(long, value_parser = parse_uid_gid)]
        uid_gid: Option<(u32, u32)>,
        /// GitHub API base (GHES); defaults to CARETAKER_GITHUB_BASE_URL.
        #[arg(long, env = "CARETAKER_GITHUB_BASE_URL")]
        base_url: Option<String>,
    },
    /// Mint and rewrite the slot on a schedule (or once).
    Refresh {
        #[arg(long, value_parser = parse_console)]
        console: String,
        #[arg(long)]
        slot: PathBuf,
        #[arg(long, value_parser = parse_uid_gid)]
        uid_gid: Option<(u32, u32)>,
        #[arg(long, env = "CARETAKER_GITHUB_BASE_URL")]
        base_url: Option<String>,
        /// Seconds between refreshes.
        #[arg(long, default_value_t = DEFAULT_INTERVAL_SECS)]
        interval_secs: u64,
        /// Stop after this many refreshes (default: run until stopped).
        #[arg(long, conflicts_with = "once")]
        max_refreshes: Option<u64>,
        /// Refresh exactly once (for a timer).
        #[arg(long)]
        once: bool,
    },
    /// Read the slot back and verify its contract; never mints.
    Check {
        #[arg(long)]
        slot: PathBuf,
        #[arg(long, value_parser = parse_uid_gid)]
        uid_gid: Option<(u32, u32)>,
    },
}

#[derive(Debug, Serialize)]
struct TokenReceipt {
    action: String,
    console: Option<String>,
    path: String,
    mode: String,
    owner: Option<String>,
    sha256: String,
    bytes: usize,
    expires_at: Option<DateTime<Utc>>,
}

fn receipt(
    action: &str,
    console: Option<&str>,
    slot: &SlotReceipt,
    expires_at: Option<DateTime<Utc>>,
) -> TokenReceipt {
    TokenReceipt {
        action: action.to_owned(),
        console: console.map(str::to_owned),
        path: slot.path.display().to_string(),
        mode: format!("{:04o}", slot.mode),
        owner: slot.owner.map(|(uid, gid)| format!("{uid}:{gid}")),
        sha256: slot.sha256.clone(),
        bytes: slot.bytes,
        expires_at,
    }
}

fn print_receipt(value: &TokenReceipt) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).context("serialising the token receipt")?
    );
    Ok(())
}

pub async fn run(cmd: TokenCmd) -> Result<()> {
    match cmd {
        TokenCmd::VerifyReview {
            app_id,
            installation_id,
            repository_id,
            repository,
            base,
            base_sha,
        } => {
            let provider = GitHubAppCredential::from_env()?.token_provider()?;
            caretaker_forge_github::review::ReviewTarget {
                app_id,
                installation_id,
                repo_id: repository_id,
                repository: &repository,
                base: &base,
                base_sha: &base_sha,
            }
            .check(&provider)
            .await
            .context("GitHub review installation check failed")?;
            println!(
                "{}",
                serde_json::json!({
                    "action":"verify-review","app_id":app_id,"installation_id":installation_id,
                    "repository_id":repository_id,"repository":repository,"base":base,"base_sha":base_sha,
                    "protected":true,"checked_at":Utc::now()
                })
            );
            Ok(())
        }
        TokenCmd::Mint {
            console,
            slot,
            uid_gid,
            base_url,
        } => {
            let receipt = mint_and_write(&console, slot, uid_gid, base_url).await?;
            print_receipt(&receipt)
        }
        TokenCmd::Refresh {
            console,
            slot,
            uid_gid,
            base_url,
            interval_secs,
            max_refreshes,
            once,
        } => {
            let limit = if once { Some(1) } else { max_refreshes };
            let mut refreshes = 0u64;
            loop {
                let receipt = mint_and_write(&console, slot.clone(), uid_gid, base_url.clone()).await?;
                print_receipt(&receipt)?;
                refreshes += 1;
                if limit.is_some_and(|limit| refreshes >= limit) {
                    return Ok(());
                }
                tokio::time::sleep(StdDuration::from_secs(interval_secs)).await;
            }
        }
        TokenCmd::Check { slot, uid_gid } => {
            let target = SlotTarget::new(slot, uid_gid);
            let checked = check_token_slot(&target).context("checking the token slot")?;
            tracing::info!(
                path = %checked.path.display(),
                sha256 = %checked.sha256,
                bytes = checked.bytes,
                "token slot verified"
            );
            print_receipt(&receipt("check", None, &checked, None))
        }
    }
}

async fn mint_and_write(
    console: &str,
    slot: PathBuf,
    uid_gid: Option<(u32, u32)>,
    base_url: Option<String>,
) -> Result<TokenReceipt> {
    let credential =
        GitHubAppCredential::from_env().context("reading the GitHub App credential from the environment")?;
    let credential = match base_url {
        Some(base_url) => credential.with_base_url(base_url),
        None => credential,
    };
    let provider = credential
        .token_provider()
        .context("initialising the GitHub App token provider")?;
    let minted = provider
        .mint()
        .await
        .context("minting a GitHub App installation token")?;
    let expires_at = minted.expires_at();
    let target = SlotTarget::new(slot, uid_gid);
    let written = write_token_slot(&target, &minted).context("writing the token slot")?;
    tracing::info!(
        console,
        path = %written.path.display(),
        sha256 = %written.sha256,
        bytes = written.bytes,
        expires_at = %expires_at,
        "minted and wrote the token slot"
    );
    Ok(TokenReceipt {
        action: "mint".to_owned(),
        console: Some(console.to_owned()),
        path: written.path.display().to_string(),
        mode: format!("{:04o}", written.mode),
        owner: written.owner.map(|(uid, gid)| format!("{uid}:{gid}")),
        sha256: written.sha256,
        bytes: written.bytes,
        expires_at: Some(expires_at),
    })
}

fn parse_console(raw: &str) -> Result<String, String> {
    let valid = !raw.is_empty()
        && raw.len() <= 32
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && raw.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit());
    if valid {
        Ok(raw.to_owned())
    } else {
        Err("the console label must match [a-z0-9][a-z0-9-]{0,31}".to_owned())
    }
}

fn parse_uid_gid(raw: &str) -> Result<(u32, u32), String> {
    let (uid, gid) = raw
        .split_once(':')
        .ok_or_else(|| "expected uid:gid, e.g. 1000:1000".to_owned())?;
    let uid = uid.parse::<u32>().map_err(|_| format!("invalid uid {uid:?}"))?;
    let gid = gid.parse::<u32>().map_err(|_| format!("invalid gid {gid:?}"))?;
    Ok((uid, gid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: TokenCmd,
    }

    #[test]
    fn verify_review_requires_all_pins_and_has_no_export_slot() {
        let args = [
            "token",
            "verify-review",
            "--app-id",
            "34",
            "--installation-id",
            "23",
            "--repository-id",
            "12",
            "--repository",
            "example/repo",
            "--base",
            "main",
            "--base-sha",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        let cli = TestCli::try_parse_from(args).expect("parse pinned review");
        assert!(matches!(
            cli.cmd,
            TokenCmd::VerifyReview {
                repository_id: 12,
                ..
            }
        ));
        assert!(TestCli::try_parse_from(&args[..12]).is_err());
        assert!(TestCli::try_parse_from(args.into_iter().chain(["--slot", "/tmp/out"])).is_err());
        assert!(
            TestCli::try_parse_from(args.into_iter().chain(["--base-url", "https://example.invalid"]))
                .is_err()
        );
    }

    #[test]
    fn mint_parses_a_console_slot_and_owner() {
        let cli = TestCli::try_parse_from([
            "token",
            "mint",
            "--console",
            "0security",
            "--slot",
            "/srv/0security/slots/github-token",
            "--uid-gid",
            "1000:1000",
        ])
        .expect("parse");
        match cli.cmd {
            TokenCmd::Mint {
                console,
                slot,
                uid_gid,
                ..
            } => {
                assert_eq!(console, "0security");
                assert_eq!(slot, PathBuf::from("/srv/0security/slots/github-token"));
                assert_eq!(uid_gid, Some((1000, 1000)));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn refresh_defaults_to_half_the_token_lifetime() {
        let cli = TestCli::try_parse_from([
            "token",
            "refresh",
            "--console",
            "0security",
            "--slot",
            "/srv/0security/slots/github-token",
        ])
        .expect("parse");
        match cli.cmd {
            TokenCmd::Refresh {
                interval_secs,
                once,
                max_refreshes,
                ..
            } => {
                assert_eq!(interval_secs, 1800);
                assert!(!once);
                assert_eq!(max_refreshes, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn a_bad_uid_gid_is_refused_at_parse_time() {
        let error = TestCli::try_parse_from([
            "token",
            "check",
            "--slot",
            "/srv/0security/slots/github-token",
            "--uid-gid",
            "1000",
        ])
        .expect_err("bad uid:gid");
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn a_console_label_with_a_slash_is_refused() {
        let error = TestCli::try_parse_from([
            "token",
            "mint",
            "--console",
            "../0security",
            "--slot",
            "/srv/0security/slots/github-token",
        ])
        .expect_err("bad console");
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn once_conflicts_with_max_refreshes() {
        let error = TestCli::try_parse_from([
            "token",
            "refresh",
            "--console",
            "0security",
            "--slot",
            "/srv/0security/slots/github-token",
            "--once",
            "--max-refreshes",
            "2",
        ])
        .expect_err("conflict");
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }
}
