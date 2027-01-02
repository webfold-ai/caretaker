//! The managed installation-token slot.
//!
//! A slot is a named, owner-visible file that carries a short-lived GitHub
//! App installation token for a third-party console to read. The contract is
//! documented in `docs/github-token-slot.md`: mode 0400, a named owner, an
//! atomic replace, and a SHA-256 digest verified by reading the bytes back.
//!
//! The token itself never appears in an error, a log line or a `Debug`.

use std::fmt::Write as _;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::app_auth::MintedToken;

/// The only mode a slot may have.
pub const SLOT_MODE: u32 = 0o400;

/// A token with less than this much life left is never written.
pub const MIN_REMAINING: Duration = Duration::minutes(15);

/// Where a slot lives and who owns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotTarget {
    path: PathBuf,
    owner: Option<(u32, u32)>,
}

impl SlotTarget {
    /// `owner` is the `uid:gid` the slot is written for. When absent, the
    /// slot keeps the writer's ownership and `check` does not verify an owner.
    pub fn new(path: impl Into<PathBuf>, owner: Option<(u32, u32)>) -> Self {
        Self {
            path: path.into(),
            owner,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn owner(&self) -> Option<(u32, u32)> {
        self.owner
    }
}

/// What a successful write or check established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotReceipt {
    pub path: PathBuf,
    pub owner: Option<(u32, u32)>,
    pub mode: u32,
    pub sha256: String,
    pub bytes: usize,
}

/// A slot operation failed. Every variant names the path (or the failure)
/// without carrying the token.
#[derive(Debug, Error)]
pub enum TokenSlotError {
    #[error("slot io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("unsafe slot {path}: {reason}")]
    UnsafeSlot { path: PathBuf, reason: String },
    #[error("slot {path} has mode {mode:04o}, expected {SLOT_MODE:04o}")]
    WrongMode { path: PathBuf, mode: u32 },
    #[error("slot {path} has owner {actual}, expected {expected}")]
    WrongOwner {
        path: PathBuf,
        expected: String,
        actual: String,
    },
    #[error("cannot give slot {path} owner {uid}:{gid}: {source}")]
    OwnerUnsupported {
        path: PathBuf,
        uid: u32,
        gid: u32,
        #[source]
        source: std::io::Error,
    },
    #[error("slot digest mismatch: wrote {expected}, read back {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("refusing to write an empty token")]
    EmptyToken,
    #[error("refusing to write a token that is not a single line")]
    MultilineToken,
    #[error("refusing to write a token with {remaining_secs}s left (minimum {minimum_secs}s)")]
    NearExpiry { remaining_secs: i64, minimum_secs: i64 },
    #[error("the managed token slot is only supported on unix (0400 and uid:gid)")]
    UnsupportedPlatform,
}

impl TokenSlotError {
    fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// Removes a half-written temp file unless the write was published.
struct TempSlot {
    path: Option<PathBuf>,
}

impl TempSlot {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempSlot {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Minted bytes: the token and exactly one trailing newline.
fn slot_bytes(token: &MintedToken) -> Result<Vec<u8>, TokenSlotError> {
    let value = token.expose();
    if value.is_empty() {
        return Err(TokenSlotError::EmptyToken);
    }
    if value.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
        return Err(TokenSlotError::MultilineToken);
    }
    let mut bytes = Vec::with_capacity(value.len() + 1);
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(b'\n');
    Ok(bytes)
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(unix)]
fn owner_string(uid: u32, gid: u32) -> String {
    format!("{uid}:{gid}")
}

fn validate_target(target: &SlotTarget) -> Result<PathBuf, TokenSlotError> {
    let path = &target.path;
    if !path.is_absolute() {
        return Err(TokenSlotError::UnsafeSlot {
            path: path.clone(),
            reason: "the slot path must be absolute".to_owned(),
        });
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| TokenSlotError::UnsafeSlot {
            path: path.clone(),
            reason: "the slot path has no parent directory".to_owned(),
        })?
        .to_path_buf();
    let parent_meta = fs::symlink_metadata(&parent).map_err(|e| TokenSlotError::io(&parent, e))?;
    if parent_meta.file_type().is_symlink() {
        return Err(TokenSlotError::UnsafeSlot {
            path: path.clone(),
            reason: format!("the parent directory {} is a symlink", parent.display()),
        });
    }
    if !parent_meta.is_dir() {
        return Err(TokenSlotError::UnsafeSlot {
            path: path.clone(),
            reason: format!("the parent {} is not a directory", parent.display()),
        });
    }
    Ok(parent)
}

fn verify_file(
    path: &Path,
    owner: Option<(u32, u32)>,
    expected_digest: Option<&str>,
) -> Result<SlotReceipt, TokenSlotError> {
    let meta = fs::symlink_metadata(path).map_err(|e| TokenSlotError::io(path, e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(TokenSlotError::UnsafeSlot {
            path: path.to_path_buf(),
            reason: "not a regular file (symlink, device or directory)".to_owned(),
        });
    }
    #[cfg(unix)]
    let mode = meta.permissions().mode() & 0o7777;
    #[cfg(not(unix))]
    let mode = 0;
    #[cfg(unix)]
    {
        if mode != SLOT_MODE {
            return Err(TokenSlotError::WrongMode {
                path: path.to_path_buf(),
                mode,
            });
        }
        if let Some((uid, gid)) = owner {
            if meta.uid() != uid || meta.gid() != gid {
                return Err(TokenSlotError::WrongOwner {
                    path: path.to_path_buf(),
                    expected: owner_string(uid, gid),
                    actual: owner_string(meta.uid(), meta.gid()),
                });
            }
        }
    }
    #[cfg(not(unix))]
    let _ = owner;
    let bytes = fs::read(path).map_err(|e| TokenSlotError::io(path, e))?;
    let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if body.is_empty() {
        return Err(TokenSlotError::EmptyToken);
    }
    if body.contains(&b'\n') || body.contains(&b'\r') || body.contains(&b'\0') {
        return Err(TokenSlotError::MultilineToken);
    }
    let sha256 = sha256_hex(&bytes);
    if let Some(expected) = expected_digest {
        if expected != sha256 {
            return Err(TokenSlotError::DigestMismatch {
                expected: expected.to_owned(),
                actual: sha256,
            });
        }
    }
    Ok(SlotReceipt {
        path: path.to_path_buf(),
        owner,
        mode,
        sha256,
        bytes: bytes.len(),
    })
}

/// Write `token` to `target` atomically, as mode 0400, owner `target.owner`.
///
/// A refusal leaves an existing slot byte-identical: the new bytes live in a
/// temp file in the same directory until every check has passed and the
/// rename publishes them.
pub fn write_token_slot(target: &SlotTarget, token: &MintedToken) -> Result<SlotReceipt, TokenSlotError> {
    // 0400 and uid:gid have no meaning off unix; refuse rather than write a
    // slot with weaker protection.
    if !cfg!(unix) {
        return Err(TokenSlotError::UnsupportedPlatform);
    }
    let remaining_secs = token.remaining_secs(Utc::now());
    if remaining_secs < MIN_REMAINING.num_seconds() {
        return Err(TokenSlotError::NearExpiry {
            remaining_secs,
            minimum_secs: MIN_REMAINING.num_seconds(),
        });
    }
    let bytes = slot_bytes(token)?;
    let expected_digest = sha256_hex(&bytes);
    let parent = validate_target(target)?;

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = target
        .path
        .file_name()
        .ok_or_else(|| TokenSlotError::UnsafeSlot {
            path: target.path.clone(),
            reason: "the slot path names no file".to_owned(),
        })?
        .to_string_lossy()
        .into_owned();
    let temp_path = parent.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(SLOT_MODE);
    let mut file = options
        .open(&temp_path)
        .map_err(|e| TokenSlotError::io(&temp_path, e))?;
    let mut guard = TempSlot::new(temp_path.clone());

    #[cfg(unix)]
    if let Some((uid, gid)) = target.owner {
        std::os::unix::fs::chown(&temp_path, Some(uid), Some(gid)).map_err(|source| {
            if matches!(
                source.kind(),
                ErrorKind::PermissionDenied | ErrorKind::InvalidInput
            ) {
                TokenSlotError::OwnerUnsupported {
                    path: temp_path.clone(),
                    uid,
                    gid,
                    source,
                }
            } else {
                TokenSlotError::io(&temp_path, source)
            }
        })?;
    }
    #[cfg(not(unix))]
    if target.owner.is_some() {
        return Err(TokenSlotError::UnsupportedPlatform);
    }

    // Never replace a slot that belongs to another principal. The temp file
    // is ours, so its ownership is the writer's (or the requested owner).
    #[cfg(unix)]
    let temp_meta = fs::symlink_metadata(&temp_path).map_err(|e| TokenSlotError::io(&temp_path, e))?;
    match fs::symlink_metadata(&target.path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(TokenSlotError::io(&target.path, error)),
        Ok(existing) => {
            if existing.file_type().is_symlink() || !existing.is_file() {
                return Err(TokenSlotError::UnsafeSlot {
                    path: target.path.clone(),
                    reason: "the existing slot is not a regular file".to_owned(),
                });
            }
            #[cfg(unix)]
            if existing.uid() != temp_meta.uid() || existing.gid() != temp_meta.gid() {
                return Err(TokenSlotError::UnsafeSlot {
                    path: target.path.clone(),
                    reason: format!(
                        "the existing slot is owned by {}, the writer is {}",
                        owner_string(existing.uid(), existing.gid()),
                        owner_string(temp_meta.uid(), temp_meta.gid())
                    ),
                });
            }
        }
    }

    file.write_all(&bytes)
        .map_err(|e| TokenSlotError::io(&temp_path, e))?;
    file.sync_all().map_err(|e| TokenSlotError::io(&temp_path, e))?;
    drop(file);

    verify_file(&temp_path, target.owner, Some(&expected_digest))?;

    fs::rename(&temp_path, &target.path).map_err(|e| TokenSlotError::io(&target.path, e))?;
    guard.disarm();

    // Make the rename durable before reporting success.
    #[cfg(unix)]
    {
        let dir = File::open(&parent).map_err(|e| TokenSlotError::io(&parent, e))?;
        dir.sync_all().map_err(|e| TokenSlotError::io(&parent, e))?;
    }

    verify_file(&target.path, target.owner, Some(&expected_digest))
}

/// Read a slot back and verify its contract. Never mints.
pub fn check_token_slot(target: &SlotTarget) -> Result<SlotReceipt, TokenSlotError> {
    if !cfg!(unix) {
        return Err(TokenSlotError::UnsupportedPlatform);
    }
    validate_target(target)?;
    verify_file(&target.path, target.owner, None)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn current_owner() -> (u32, u32) {
        // A file we own: its metadata is this process's effective uid/gid,
        // without needing a libc euid call.
        let dir = tempfile::tempdir().expect("tempdir");
        let probe = dir.path().join("probe");
        fs::write(&probe, b"x").expect("probe");
        let meta = fs::symlink_metadata(&probe).expect("probe metadata");
        (meta.uid(), meta.gid())
    }

    fn minted(value: &str, minutes_left: i64) -> MintedToken {
        MintedToken::new(value, Utc::now() + Duration::minutes(minutes_left))
    }

    fn target(dir: &tempfile::TempDir) -> SlotTarget {
        SlotTarget::new(dir.path().join("github-token"), Some(current_owner()))
    }

    #[test]
    fn writes_a_0400_slot_with_a_verified_digest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = target(&dir);
        let receipt = write_token_slot(&target, &minted("ghs_fixture_token", 60)).expect("write");

        let meta = fs::symlink_metadata(target.path()).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o7777, SLOT_MODE);
        assert_eq!(meta.uid(), current_owner().0);
        assert_eq!(fs::read(target.path()).expect("read"), b"ghs_fixture_token\n");
        assert_eq!(receipt.sha256, sha256_hex(b"ghs_fixture_token\n"));
        assert_eq!(receipt.bytes, 18);

        // No temp file survives a successful write.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .expect("readdir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp file left behind: {leftovers:?}");
    }

    #[test]
    fn check_reads_back_the_same_contract() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = target(&dir);
        let written = write_token_slot(&target, &minted("ghs_fixture_token", 60)).expect("write");
        let checked = check_token_slot(&target).expect("check");
        assert_eq!(checked.sha256, written.sha256);
        assert_eq!(checked.mode, SLOT_MODE);
        assert_eq!(checked.owner, Some(current_owner()));
    }

    #[test]
    fn refuses_a_symlinked_slot_and_leaves_the_victim_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        fs::write(&victim, b"do not touch").expect("victim");
        let link = dir.path().join("github-token");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");
        let target = SlotTarget::new(&link, Some(current_owner()));

        let error = write_token_slot(&target, &minted("ghs_fixture_token", 60)).expect_err("refuse");
        assert!(matches!(error, TokenSlotError::UnsafeSlot { .. }));
        assert_eq!(fs::read(&victim).expect("victim"), b"do not touch");
    }

    #[test]
    fn refuses_a_symlinked_parent_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        fs::create_dir(&real).expect("mkdir");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let target = SlotTarget::new(link.join("github-token"), None);
        let error = write_token_slot(&target, &minted("ghs_fixture_token", 60)).expect_err("refuse");
        assert!(matches!(error, TokenSlotError::UnsafeSlot { .. }));
    }

    #[test]
    fn refuses_a_missing_parent_instead_of_creating_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = SlotTarget::new(dir.path().join("absent").join("github-token"), None);
        let error = write_token_slot(&target, &minted("ghs_fixture_token", 60)).expect_err("refuse");
        assert!(matches!(error, TokenSlotError::Io { .. }));
        assert!(!dir.path().join("absent").exists());
    }

    #[test]
    fn refuses_an_empty_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let error = write_token_slot(&target(&dir), &minted("", 60)).expect_err("empty token refused");
        assert!(matches!(error, TokenSlotError::EmptyToken));
    }

    #[test]
    fn refuses_a_multiline_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let error =
            write_token_slot(&target(&dir), &minted("line1\nline2", 60)).expect_err("multiline refused");
        assert!(matches!(error, TokenSlotError::MultilineToken));
    }

    #[test]
    fn refuses_a_near_expiry_token_and_keeps_the_previous_slot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = target(&dir);
        write_token_slot(&target, &minted("ghs_first_token", 60)).expect("first write");
        let before = fs::read(target.path()).expect("read");

        let error =
            write_token_slot(&target, &minted("ghs_second_token", 1)).expect_err("near expiry refused");
        assert!(matches!(error, TokenSlotError::NearExpiry { .. }));
        assert_eq!(fs::read(target.path()).expect("read"), before);
    }

    #[test]
    fn a_wrong_mode_is_refused_by_check() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = target(&dir);
        write_token_slot(&target, &minted("ghs_fixture_token", 60)).expect("write");
        fs::set_permissions(target.path(), fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = check_token_slot(&target).expect_err("wrong mode");
        assert!(matches!(error, TokenSlotError::WrongMode { mode: 0o644, .. }));
    }

    #[test]
    fn an_unowned_file_is_not_replaced_without_root() {
        // Requesting a uid this process cannot become must fail with a
        // typed refusal, never a half-written slot.
        let dir = tempfile::tempdir().expect("tempdir");
        let (uid, gid) = current_owner();
        // Running as root, chown succeeds and there is no refusal to test.
        let probe = dir.path().join("probe-chown");
        fs::write(&probe, b"x").expect("probe");
        if std::os::unix::fs::chown(&probe, Some(uid + 1), Some(gid)).is_ok() {
            let _ = std::os::unix::fs::chown(&probe, Some(uid), Some(gid));
            return;
        }
        let target = SlotTarget::new(dir.path().join("github-token"), Some((uid + 1, gid)));
        let error = write_token_slot(&target, &minted("ghs_fixture_token", 60)).expect_err("cannot chown");
        assert!(matches!(error, TokenSlotError::OwnerUnsupported { .. }));
        assert!(!target.path().exists());
    }

    #[test]
    fn debug_of_a_minted_token_is_redacted() {
        let token = minted("ghs_super_secret_value", 60);
        let printed = format!("{token:?}");
        assert!(printed.contains("[REDACTED]"));
        assert!(!printed.contains("ghs_super_secret_value"));
    }

    #[test]
    fn remaining_secs_is_relative_to_the_given_instant() {
        let expires_at = Utc.timestamp_opt(2_000_000_000, 0).single().expect("time");
        let token = MintedToken::new("ghs_fixture_token", expires_at);
        assert_eq!(
            token.remaining_secs(Utc.timestamp_opt(1_999_999_400, 0).single().expect("time")),
            600
        );
    }
}
