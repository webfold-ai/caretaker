//! `caretaker-bump` — caretakers' internal replacement for `release-plz`.
//!
//! Lifted into caretakers so we own the release pipeline instead of
//! depending on `release-plz/action@v0.5` from `JoinVerse/release-plz`.
//! This crate covers the small subset we actually use:
//!
//! 1. Inspect conventional commits since the last release tag.
//! 2. Decide the next semver bump based on prefix + `BREAKING CHANGE`
//!    markers in body / footer.
//! 3. Check every configured external registry (`.caretaker/release-targets.toml`)
//!    and refuse to plan or apply while a registry holds a version or tag
//!    that git history never earned.
//! 4. Rewrite `Cargo.toml` + `Cargo.lock` + `CHANGELOG.md`.
//! 5. Emit a tagged commit.
//! 6. Emit a §3.2 authorizer-verdict evidence event for the bump.
//!
//! ## Why not the rest of `release-plz`?
//!
//! `release-plz` covers cross-ecosystem release tooling (PyPI, npm,
//! cargo, …), provs signing for crates.io publishing, owner-team
//! notifications, and multi-package workspace templating. We do not
//! need those: caretakers is single-package-Rust, privately published,
//! with a single signing key. Lifting the small subset here is
//! ~600 LOC against ~14k LOC upstream.
//!
//! ## Surface
//!
//! ```ignore
//! caretakers-bump plan                      # dry-run; print the would-be version + diff
//! caretakers-bump plan --json               # JSON output for CI parsing
//! caretakers-bump apply                     # commit + tag the bump
//! caretakers-bump apply --auto-push         # also `git push && git push --tags`
//! caretakers-bump tag --version 0.1.1 --push
//! ```
//!
//! Reference: docs/COMPLIANCE.md §11.4 (semver-driven release), §11.3
//! (evidence emission), docs/RELEASE.md (registry guard).

#![forbid(unsafe_code)]
// `caretaker-bump` is internal to caretakers; we keep
// `missing_docs` off so individual modules can drop them.
// When caretakers-bump becomes a public API crate we
// re-enable and audit the docstrings in one pass.
#![allow(missing_docs)]

#[cfg(test)]
extern crate self as caretaker_bump;

pub mod apply;
pub mod basis;
pub mod changelog;
pub mod commit;
pub mod crates;
pub mod evidence;
pub mod history;
pub mod image;
pub mod plan;
pub mod publish_seam;
pub mod registry;
pub mod rewrite;
pub mod version;

pub use basis::{unreleased_basis, BasisRefusal, Offender};
pub use commit::{parse_log_range, CommitKind, ConventionalCommit};
pub use crates::{
    cargo_registry_env, credential_provider_env, dirty_allowance, has_crate_targets, index_env,
    manifest_version, member_manifest_version, publish_args, refuse_already_published, release_crates,
    workspace_packages, CargoRegistryPublisher, CratePublishDeferral, CratePublishRequest, CratePublisher,
    CrateReceipt, CrateReleaseError, CrateReleaseOptions, CrateReleaseOutcome, DirtyAllowance,
    WorkspacePackage, CREDENTIAL_PROVIDER_ENV_SUFFIX, INDEX_ENV_SUFFIX,
};
pub use image::{
    check_credential_metadata, default_slot_dir, default_slot_path, image_tag, owner_setup_line,
    owner_verdict, publish_image_tags, push_slot_env, release_images, tag_image_layout, CredentialSlotError,
    ImageDigest, ImageLayoutError, ImagePublishError, ImagePublishRequest, ImagePublisher, ImageReleaseError,
    ImageReleaseOptions, ImageTagRecovery, ImageTagRequest, OciLayout, OciLayoutManifest,
    OciRegistryPublisher, PushCredential, PushCredentialSlot, PushedImage,
};
pub use plan::{plan_bump, BumpDecision, BumpPlan};
pub use registry::{
    check_registry, check_repo_registry, private_registry_env_prefix, HttpRegistrySource, PrivateRegistryApi,
    PrivateRegistryEndpoint, PrivateRegistrySource, PublishedInventory, RegistryCheckReport,
    RegistryGuardError, RegistryKind, RegistryReason, RegistryReceipt, RegistrySource, RegistryStatus,
    ReleaseTarget, ReleaseTargetsConfig, TargetKind,
};
pub use version::{BumpKind, SemVer};
