//! Operator-only local Issue Scout. The catalog is reviewed local input, not
//! an HTTP request, public URL list or installation credential.
use anyhow::{anyhow, Context, Result};
use caretaker_forge_github::issue_scout::{CuratedRepo, PublicGitHubSource};
use clap::Args;
use std::{io::Read, path::PathBuf};

const MAX_CATALOG_BYTES: u64 = 16 * 1024;

#[derive(Debug, Args)]
pub struct ScoutArgs {
    /// Locally reviewed JSON entry for exactly one ordinary public repository.
    /// Contains catalog_scope, owner, name, repository_id, ordinary_labels,
    /// and policy_observed_at (UTC epoch seconds from the review).
    #[arg(long)]
    pub catalog: PathBuf,
    /// Emit a byte-integrity envelope for a server-owned static publication.
    /// The operator must verify the source, keep publication fresh and replace it atomically.
    #[arg(long)]
    pub snapshot: bool,
}

fn parse_catalog(reader: impl Read) -> Result<CuratedRepo> {
    let mut bytes = Vec::new();
    reader.take(MAX_CATALOG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CATALOG_BYTES {
        return Err(anyhow!("issue scout catalog exceeds 16 KiB"));
    }
    serde_json::from_slice(&bytes).context("invalid reviewed issue scout catalog")
}

pub async fn run(args: ScoutArgs) -> Result<()> {
    let file = std::fs::File::open(&args.catalog).context("open reviewed issue scout catalog")?;
    let repo = parse_catalog(file)?;
    let reader = PublicGitHubSource::new().map_err(|e| anyhow!("issue scout: {e:?}"))?;
    let report = reader
        .read(&repo)
        .await
        .map_err(|e| anyhow!("issue scout: {e:?}"))?;
    let value = if args.snapshot {
        let now = u64::try_from(chrono::Utc::now().timestamp()).context("invalid system time")?;
        report
            .export(&repo, now)
            .map_err(|e| anyhow!("issue scout snapshot: {e:?}"))?
    } else {
        report.to_json()
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn single_reviewed_catalog_and_unknown_fields_rejected() {
        let v = br#"{"catalog_scope":"local-review","owner":"example","name":"project","repository_id":42,"ordinary_labels":["good first issue"],"policy_observed_at":1800000000}"#;
        let c = parse_catalog(v.as_slice()).unwrap();
        assert_eq!(c.repository_id, 42);
        let mut value: serde_json::Value = serde_json::from_slice(v).unwrap();
        value["url"] = serde_json::json!("https://example.invalid");
        assert!(parse_catalog(serde_json::to_vec(&value).unwrap().as_slice()).is_err());
        assert!(parse_catalog(serde_json::to_vec(&vec![value]).unwrap().as_slice()).is_err());
        assert!(parse_catalog(vec![b' '; MAX_CATALOG_BYTES as usize + 1].as_slice()).is_err());
    }
}
