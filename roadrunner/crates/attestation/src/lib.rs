//! DSSE/in-toto/SLSA-style result evidence — **not yet built.** The intended consumer is
//! `executor-buildkit`'s output (an image digest needs provenance saying what inputs/toolchain
//! produced it to be worth anything) and eventually every executor's `JobResult`. No attestation
//! is produced anywhere in this workspace yet — a `JobResult` today is just exit status + output,
//! unsigned.
