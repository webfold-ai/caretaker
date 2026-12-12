//! The pinned build input and the gate on its output.
//!
//! INV-01: a build is reproducible from pinned inputs, so nothing mutable is resolved at build
//! time. A branch name is not a pin; a 40-hex commit is. The same pinned inputs produce the same
//! [`BuildSpec::dedupe_key`], so a push and the PR for the same commit build once.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::lane::{ArtifactKind, Lane};

/// Whether a build's inputs have been reviewed. Mirrors `lore-runner`'s `TrustClass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Trusted,
    Untrusted,
}

/// Network policy for the build sandbox (INV-17: no general egress).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Egress {
    None,
    /// Only these hosts (package registries, the source remote).
    Allowlist(Vec<String>),
}

impl Default for Egress {
    /// No egress: the safe reading of an omitted setting.
    fn default() -> Self {
        Self::None
    }
}

/// A source pin: repository plus an immutable commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRef {
    pub repo_url: String,
    /// 40 lowercase hex characters. Branches and tags are resolved *before* a build exists.
    pub commit: String,
    /// Directory inside the repository to build from; empty for the root.
    #[serde(default)]
    pub subdir: String,
}

/// The signed recipe (id + version) the deploy half will use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeRef {
    pub id: String,
    pub version: String,
}

/// Everything a build is allowed to depend on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSpec {
    pub project: String,
    pub source: SourceRef,
    pub artifact: ArtifactKind,
    /// A lane request; `None` means "the default for this artifact and trust".
    pub lane: Option<Lane>,
    pub trust: Trust,
    pub egress: Egress,
    pub recipe: RecipeRef,
    /// Reference to the immutable, encrypted env snapshot (INV-04), never its contents.
    pub env_snapshot_ref: Option<String>,
    /// Toolchain/builder identity (e.g. a buildpack or builder image digest).
    pub toolchain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildSpecError {
    #[error("project must not be empty")]
    EmptyProject,
    #[error("commit must be 40 lowercase hex characters, got {0:?}")]
    BadCommit(String),
    #[error("repo_url must be https:// (got {0:?})")]
    BadRepoUrl(String),
    #[error("subdir must be relative and contain no `..` segment (got {0:?})")]
    BadSubdir(String),
    #[error("untrusted builds may not use an egress allowlist (got {0} host(s))")]
    UntrustedEgress(usize),
    #[error("toolchain must be pinned (non-empty)")]
    EmptyToolchain,
}

impl BuildSpec {
    /// Reject specs that would resolve something mutable or run unsafely.
    pub fn validate(&self) -> Result<(), BuildSpecError> {
        if self.project.trim().is_empty() {
            return Err(BuildSpecError::EmptyProject);
        }
        let c = &self.source.commit;
        if c.len() != 40
            || !c
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(BuildSpecError::BadCommit(c.clone()));
        }
        if !self.source.repo_url.starts_with("https://") {
            return Err(BuildSpecError::BadRepoUrl(self.source.repo_url.clone()));
        }
        let sd = &self.source.subdir;
        if sd.starts_with('/') || sd.split('/').any(|seg| seg == "..") {
            return Err(BuildSpecError::BadSubdir(sd.clone()));
        }
        if self.toolchain.trim().is_empty() {
            return Err(BuildSpecError::EmptyToolchain);
        }
        // An untrusted build gets no network at all: dependencies must come from the lockfile
        // cache, not a live registry an attacker's build script could talk to.
        if self.trust == Trust::Untrusted {
            if let Egress::Allowlist(hosts) = &self.egress {
                return Err(BuildSpecError::UntrustedEgress(hosts.len()));
            }
        }
        Ok(())
    }

    /// Stable hash of the pinned inputs, for build dedupe and cache keys.
    ///
    /// Excludes the lane and trust class: they decide *where* the build runs, not *what* it
    /// produces, and INV-01 says the same pinned inputs give the same artifact. Fields are
    /// length-prefixed so `("ab","c")` and `("a","bc")` cannot collide.
    #[must_use]
    pub fn dedupe_key(&self) -> String {
        let mut h = Sha256::new();
        let mut field = |s: &str| {
            h.update((s.len() as u64).to_be_bytes());
            h.update(s.as_bytes());
        };
        field(&self.project);
        field(&self.source.repo_url);
        field(&self.source.commit);
        field(&self.source.subdir);
        field(&format!("{:?}", self.artifact));
        field(&self.recipe.id);
        field(&self.recipe.version);
        field(self.env_snapshot_ref.as_deref().unwrap_or(""));
        field(&self.toolchain);
        hex::encode(h.finalize())
    }
}

/// A pointer to evidence (SBOM, provenance, signature) stored elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// Content digest of the evidence document, `sha256:<64 hex>`.
    pub digest: String,
    pub uri: String,
}

/// What a build lane reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildOutput {
    /// Image/artifact content digest, `sha256:<64 hex>`.
    pub digest: String,
    pub size_bytes: u64,
    pub lane: Lane,
    pub sbom: Option<EvidenceRef>,
    pub provenance: Option<EvidenceRef>,
    pub signature: Option<EvidenceRef>,
}

/// What must accompany an artifact before it may be published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishPolicy {
    pub require_sbom: bool,
    pub require_provenance: bool,
    pub require_signature: bool,
}

impl PublishPolicy {
    /// `serde` default for a project: production-grade evidence unless it opts out.
    #[must_use]
    pub const fn production() -> Self {
        Self::PRODUCTION
    }

    /// Production artifacts carry the full set.
    pub const PRODUCTION: Self = Self {
        require_sbom: true,
        require_provenance: true,
        require_signature: true,
    };
    /// Previews need only a valid digest: they are throwaway and TTL-bound.
    pub const PREVIEW: Self = Self {
        require_sbom: false,
        require_provenance: false,
        require_signature: false,
    };
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PublishError {
    #[error("digest {0:?} is not sha256:<64 hex>")]
    BadDigest(String),
    #[error("missing required evidence: {0}")]
    MissingEvidence(&'static str),
    #[error("evidence digest {0:?} is not sha256:<64 hex>")]
    BadEvidenceDigest(String),
}

/// `sha256:` followed by exactly 64 lowercase hex characters.
#[must_use]
pub fn is_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl BuildOutput {
    /// The publish gate: refuse an artifact that is not addressable by digest, or that lacks
    /// the evidence the policy demands. Tag-only references never pass.
    pub fn check_publishable(&self, policy: PublishPolicy) -> Result<(), PublishError> {
        if !is_sha256_digest(&self.digest) {
            return Err(PublishError::BadDigest(self.digest.clone()));
        }
        for (required, name, ev) in [
            (policy.require_sbom, "sbom", &self.sbom),
            (policy.require_provenance, "provenance", &self.provenance),
            (policy.require_signature, "signature", &self.signature),
        ] {
            match ev {
                None if required => return Err(PublishError::MissingEvidence(name)),
                Some(e) if !is_sha256_digest(&e.digest) => {
                    return Err(PublishError::BadEvidenceDigest(e.digest.clone()))
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    pub(crate) fn spec() -> BuildSpec {
        BuildSpec {
            project: "acme/site".into(),
            source: SourceRef {
                repo_url: "https://github.com/acme/site.git".into(),
                commit: "a".repeat(40),
                subdir: String::new(),
            },
            artifact: ArtifactKind::OciImage,
            lane: None,
            trust: Trust::Trusted,
            egress: Egress::Allowlist(vec!["registry.npmjs.org".into()]),
            recipe: RecipeRef {
                id: "static-site".into(),
                version: "1.2.0".into(),
            },
            env_snapshot_ref: Some("snap-1".into()),
            toolchain: "builder@sha256:1".into(),
        }
    }

    fn digest(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn output() -> BuildOutput {
        let ev = EvidenceRef {
            digest: digest('b'),
            uri: "oci://x".into(),
        };
        BuildOutput {
            digest: digest('a'),
            size_bytes: 10,
            lane: Lane::OciYouki,
            sbom: Some(ev.clone()),
            provenance: Some(ev.clone()),
            signature: Some(ev),
        }
    }

    #[test]
    fn a_pinned_spec_validates() {
        spec().validate().unwrap();
    }

    #[test]
    fn a_branch_name_is_not_a_pin() {
        let mut s = spec();
        s.source.commit = "main".into();
        assert!(matches!(s.validate(), Err(BuildSpecError::BadCommit(_))));
        s.source.commit = "A".repeat(40); // uppercase hex is not canonical
        assert!(matches!(s.validate(), Err(BuildSpecError::BadCommit(_))));
    }

    #[test]
    fn source_path_escapes_are_rejected() {
        for bad in ["/etc", "../x", "a/../../b"] {
            let mut s = spec();
            s.source.subdir = bad.into();
            assert!(
                matches!(s.validate(), Err(BuildSpecError::BadSubdir(_))),
                "{bad}"
            );
        }
        let mut s = spec();
        s.source.subdir = "apps/web".into();
        s.validate().unwrap();
    }

    #[test]
    fn non_https_remotes_are_rejected() {
        let mut s = spec();
        s.source.repo_url = "git@github.com:acme/site.git".into();
        assert!(matches!(s.validate(), Err(BuildSpecError::BadRepoUrl(_))));
    }

    #[test]
    fn untrusted_builds_get_no_egress_allowlist() {
        let mut s = spec();
        s.trust = Trust::Untrusted;
        assert!(matches!(
            s.validate(),
            Err(BuildSpecError::UntrustedEgress(1))
        ));
        s.egress = Egress::None;
        s.validate().unwrap();
    }

    #[test]
    fn dedupe_key_ignores_where_it_runs_but_not_what_it_builds() {
        let base = spec();
        let mut elsewhere = spec();
        elsewhere.lane = Some(Lane::Firecracker);
        elsewhere.trust = Trust::Untrusted;
        assert_eq!(base.dedupe_key(), elsewhere.dedupe_key());

        let mut other_commit = spec();
        other_commit.source.commit = "b".repeat(40);
        assert_ne!(base.dedupe_key(), other_commit.dedupe_key());
        let mut other_env = spec();
        other_env.env_snapshot_ref = Some("snap-2".into());
        assert_ne!(
            base.dedupe_key(),
            other_env.dedupe_key(),
            "a different env snapshot is a different build"
        );
        let mut other_toolchain = spec();
        other_toolchain.toolchain = "builder@sha256:2".into();
        assert_ne!(base.dedupe_key(), other_toolchain.dedupe_key());
    }

    #[test]
    fn dedupe_key_fields_cannot_blur_into_each_other() {
        // Same concatenated text across the project/recipe-id boundary, different split.
        let mut left = spec();
        left.project = "ab".into();
        left.recipe.id = "c".into();
        let mut right = spec();
        right.project = "a".into();
        right.recipe.id = "bc".into();
        assert_ne!(left.dedupe_key(), right.dedupe_key());
    }

    #[test]
    fn production_needs_full_evidence_and_preview_does_not() {
        output()
            .check_publishable(PublishPolicy::PRODUCTION)
            .unwrap();
        let mut o = output();
        o.signature = None;
        assert_eq!(
            o.check_publishable(PublishPolicy::PRODUCTION),
            Err(PublishError::MissingEvidence("signature"))
        );
        o.check_publishable(PublishPolicy::PREVIEW).unwrap();
    }

    #[test]
    fn a_tag_or_short_digest_never_publishes() {
        for bad in [
            "latest",
            "sha256:abc",
            "sha1:".to_string().as_str(),
            &format!("sha256:{}", "G".repeat(64)),
        ] {
            let mut o = output();
            o.digest = bad.into();
            assert!(matches!(
                o.check_publishable(PublishPolicy::PREVIEW),
                Err(PublishError::BadDigest(_))
            ));
        }
    }

    #[test]
    fn evidence_must_itself_be_digest_addressed() {
        let mut o = output();
        o.sbom = Some(EvidenceRef {
            digest: "nope".into(),
            uri: "x".into(),
        });
        assert!(matches!(
            o.check_publishable(PublishPolicy::PREVIEW),
            Err(PublishError::BadEvidenceDigest(_))
        ));
    }
}
