//! Dockerfile/image-build executor — **not yet built.** Recording the intended spec here so it
//! isn't lost between now and implementation:
//!
//! - Runs against a separate BuildKit daemon/worker, not the job's own container (a build's
//!   layer cache and privilege needs are different from an ordinary CI job's — see
//!   `executor-oci`'s doc for why those two are deliberately separate executors, not one
//!   "container executor" that sometimes builds images).
//! - Cache is scoped by `(repo, trust_class, lockfile_hash, toolchain_version)` — a cache hit
//!   for one repo/lockfile combination must never serve another's layers.
//! - Output is not just a running container: an OCI image digest, an SBOM, and provenance data
//!   (attestation — see the `attestation` crate) sufficient to answer "what exactly got built,
//!   from what inputs, by what" after the fact.
