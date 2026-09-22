//! Artifact upload/download — **not yet built.** Job outputs (build artifacts, logs, images) need
//! a content-addressed store behind a uniform client whether the backend is an OCI registry, S3,
//! or a plain CAS. `lore`'s Ptyktos/sangdb + transport stack (this workspace's storage tier — see
//! the top-level scope doc) is the likely backing store; this crate is the typed client over it,
//! not a reimplementation of sangdb's own chunk store.
