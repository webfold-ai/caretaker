//! The `caretakerctl self-update` glue (Operately item 785, slice 1).
//!
//! Compiled only under the `self-update` cargo feature (default **off**): a default build offers
//! no such verb, compiles no updater code, and links no rustpatcher — asserted by
//! `tests/selfupdate_default_off.rs`. The version law itself lives in `selfupdate_law.rs` and is
//! tested in the default build; this module is the wiring to the real updater.
//!
//! **Build status: upstream-blocked.** rustpatcher 0.2.2's dependency tree (distributed-topic-
//! tracker 0.2.x → ed25519-dalek 3.0.0-pre.1 → curve25519-dalek `=5.0.0-pre.1` → digest built
//! against the 0.11 rc-era API) cannot coexist in one lock with this workspace's digest-0.11-
//! final consumers (`hmac 0.13` via aws-sdk-s3 through freighter-storage, sqlx 0.9.1, sha2 0.11).
//! Five resolution attempts and their proofs are in `.item-785/design-record.md`,
//! "Resolution boundary". Enabling this feature fails to compile inside curve25519-dalek until
//! upstream (rustonbsd, mirrored at Tasmanian-Cloud/rustpatcher) releases on the stable dalek
//! stack, or the owner blesses a patched fork. The wiring below is written for that day; a
//! compatible release needs at most a version-req bump here.
//!
//! Source: Tasmanian-Cloud/rustpatcher (MIT) from crates.io, pinned by version req `0.2` (0.2.2),
//! never a rev. The owner public key is a build-time input: `CARETAKER_OWNER_UPDATE_PUBKEY=<z32>`
//! on the release build. Until the owner generates the key himself (his own session, item 654
//! pattern), the committed placeholder is compiled in and the runtime gate refuses.

use anyhow::{bail, Context, Result};
use clap::Args;
use rustpatcher::Version;

use crate::selfupdate_law::{is_placeholder, CandidateBundle, SemVer, COMPILED_OWNER_PUB_KEY};

/// The embed anchor: rustpatcher's attribute macro installs a startup constructor that registers
/// the compiled owner public key and this crate's manifest version into the crate's embed cells,
/// exactly as upstream prescribes for an app binary. It sits on a no-op anchor so the shared
/// entry point in `main.rs` stays untouched in a default build.
#[allow(dead_code)]
#[rustpatcher::public_key(COMPILED_OWNER_PUB_KEY)]
fn rustpatcher_embed_anchor() {}

/// Arguments for the `self-update` verb.
#[derive(Debug, Args)]
pub struct SelfUpdateArgs {
    /// Seconds to wait for a newer owner-signed patch to land before reporting no replacement.
    /// The updater re-checks the fleet about every 56 seconds.
    #[arg(long, default_value_t = 300)]
    pub wait_secs: u64,
}

/// A rustpatcher bundle as a law [`CandidateBundle`]: the signature law is the crate's own
/// `Patch::verify` (ed25519 `verify_strict` against the compiled owner key plus hash and size
/// equality), and the advertised version is converted to the law's `SemVer`.
struct RustpatcherPatch<'a> {
    patch: &'a rustpatcher::Patch,
}

impl CandidateBundle for RustpatcherPatch<'_> {
    fn candidate_version(&self) -> Result<SemVer, crate::selfupdate_law::Refusal> {
        let v = self.patch.info().version;
        SemVer::from_components(v.0, v.1, v.2)
    }

    fn verify_signature(&self) -> std::result::Result<(), String> {
        self.patch.verify().map_err(|e| e.to_string())
    }
}

/// The verb: watch for a newer owner-signed release and replace this binary when one lands.
#[tracing::instrument(err, skip_all, fields(wait_secs = args.wait_secs))]
pub async fn run_verb(args: SelfUpdateArgs) -> Result<()> {
    #[cfg(debug_assertions)]
    {
        bail!(
            "self-update refused: this is a debug build and rustpatcher skips updater init in \
             debug builds; build --release --features self-update"
        );
    }
    #[cfg(not(debug_assertions))]
    {
        if is_placeholder(COMPILED_OWNER_PUB_KEY) {
            bail!(
                "self-update refused: the compiled owner public key is still the committed \
                 placeholder; the owner generates the key himself and it lands as \
                 CARETAKER_OWNER_UPDATE_PUBKEY on the release build (.item-785/design-record.md (d))"
            );
        }
        // The owner's ruling (item 785 slice 2) puts the ML-DSA-87 anchor first and the Ed25519
        // key in the carrier role. Both embedded public halves must be real before anything runs:
        // a placeholder is a refusal, never a skipped check.
        if let Err(refusal) = crate::selfupdate_manifest::embedded_anchor_public_key() {
            bail!("self-update refused: {refusal}");
        }
        if let Err(refusal) = crate::selfupdate_manifest::embedded_carrier_public_key() {
            bail!("self-update refused: {refusal}");
        }
        let installed = Version::current()
            .context("self-update refused: the running binary carries no readable version")?;
        tracing::info!(%installed, "self-update: watching for a newer owner-signed release");
        rustpatcher::spawn(rustpatcher::UpdaterMode::Now).await.context(
            "self-update refused: the updater could not start (the running binary may not be a \
             signed release build)",
        )?;
        tokio::time::sleep(std::time::Duration::from_secs(args.wait_secs)).await;
        bail!(
            "self-update: no replacement happened within {}s — either this is already the newest \
             owner-signed release the fleet publishes, or the fleet has none, or the DHT was \
             unreachable; the crate does not distinguish, so this is not a pass",
            args.wait_secs
        );
    }
}
