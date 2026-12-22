//! Vendored verify path of rustpatcher 0.2.1 (crates.io tarball sha256
//! `7d81217d726367137a3eccde4256a1e9a2ec761870e3e7b307e602c02eba6377`), MIT, Copyright
//! Zacharias Boehler — attribution recorded in the repository NOTICE. Vendored so the
//! signature-law tests in `selfupdate_law.rs` run the dependency's real verify code rather
//! than a paraphrase of it: the crate itself cannot compile in this workspace (the
//! pre-release dalek stack; see `.item-785/design-record.md`, "Resolution boundary"), so this
//! file is the verbatim source with only the mechanical adaptations listed below, and a test
//! pins this file's sha256 so any edit here is a deliberate re-vendor.
//!
//! Source files and what was kept:
//! - `src/version.rs`: the `Version` struct, `Display`, `PartialOrd`, `Ord` — the `cmp` body is
//!   byte-identical. Omitted: serde derives, `FromStr`, `current()` (reads the crate's embed
//!   cell), `max`/`min`/`clamp`.
//! - `src/embed.rs`: `EMBED_BOUNDS`, the region constants and construction, the compile-time
//!   size asserts, `cut_embed_section` — byte-identical. Omitted: the `OnceCell` globals and
//!   their setters/getters (the owner key is injected, see below), `get_embedded_version`,
//!   `get_embedded_patch_info`, `set_embedded_patch_info` (the sign/publish path), the
//!   `EMBED_REGION` static (it is `#[no_mangle]` upstream and would collide with the real
//!   crate's symbol in the feature-on link; `cut_embed_section`'s length check compares against
//!   `EMBED_REGION_LEN` instead — the one statement changed in that function).
//! - `src/patch.rs`: `PatchInfo`, `Patch` and `verify` — the verify body is byte-identical
//!   except the three adaptations listed inline. Omitted: `sign` and `from_self` (the sign path
//!   belongs to the publish seam), serde derives, the `SignerMut` import.
//!
//! Mechanical adaptations, each a deliberate deviation from upstream:
//! 1. `crate::` paths resolve to this module (the file stands alone outside the crate).
//! 2. `crate::get_owner_pub_key()` — upstream reads the compiled-in global that the attribute
//!    macro sets — is replaced by an owner key parameter on `verify_with_owner`; production
//!    passes the compiled key, the tests pass the test owner key.
//! 3. `VERSION_ASCII` resolves to this crate's manifest version instead of rustpatcher's (it
//!    only pads the region's placeholder bytes, which the verify path never reads).
//! 4. The macOS codesign-stripping branches are dropped (upstream-only `crate::macho`; the
//!    release host is Linux).
//! 5. `Patch`'s fields are `pub` (upstream keeps them private) so tests can construct bundles.
//! 6. The `EMBED_REGION` static is omitted and the length check uses `EMBED_REGION_LEN` (see
//!    the embed.rs note above — the only changed statement in `cut_embed_section`).
//!
//! The verifier under this code is ed25519-dalek 2.2 in tests; the feature build compiles the
//! same source against 3.0.0-pre.1. The verifier version difference is part of the disclosed
//! upstream boundary, not something this fixture can change.

use ed25519_dalek::Signature;
use sha2::Digest;
use std::cmp::Ordering;

// ===== vendored from src/version.rs =====

/// Upstream derives serde too; dropped here (the wire format is the DHT layer's concern).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version(pub i32, pub i32, pub i32);

impl Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let self_sum: i128 = ((i32::MAX as i128).pow(2) * self.0 as i128)
            + ((i32::MAX as i128).pow(1) * self.1 as i128)
            + self.2 as i128;
        let other_sum: i128 = ((i32::MAX as i128).pow(2) * other.0 as i128)
            + ((i32::MAX as i128).pow(1) * other.1 as i128)
            + other.2 as i128;
        self_sum.cmp(&other_sum)
    }
}

use std::fmt::Display;

// ===== vendored from src/embed.rs =====

// 28_bytes
// hex: 0x1742525553545041544348455242454d42454442424f554e44534217
#[doc(hidden)]
pub static EMBED_BOUNDS: &[u8] = b"\x17\x42RUSTPATCHER\x42EMBED\x42BOUNDS\x42\x17";

#[doc(hidden)]
const VERSION_FIELD_LEN: usize = 16;
// Deviation 3: upstream reads `env!("CARGO_PKG_VERSION")` of the rustpatcher crate.
#[doc(hidden)]
const VERSION_ASCII: &str = env!("CARGO_PKG_VERSION");

#[doc(hidden)]
const fn version_field_ascii_padded(s: &str) -> [u8; VERSION_FIELD_LEN] {
    let bytes = s.as_bytes();
    let mut out = [0u8; VERSION_FIELD_LEN];
    let mut i = 0;
    while i < bytes.len() && i < VERSION_FIELD_LEN {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

#[doc(hidden)]
const VERSION_BYTES: [u8; VERSION_FIELD_LEN] = version_field_ascii_padded(VERSION_ASCII);

#[doc(hidden)]
const BIN_HASH: [u8; 32] = [0; 32];
#[doc(hidden)]
const BIN_SIZE: [u8; 8] = [0; 8];
#[doc(hidden)]
const BIN_SIG: [u8; 64] = [0; 64];
#[doc(hidden)]
pub const EMBED_REGION_LEN: usize =
    28 + VERSION_BYTES.len() + BIN_HASH.len() + BIN_SIZE.len() + BIN_SIG.len() + 28;

// Assert sizes at compile time
#[doc(hidden)]
const _: () = {
    assert!(EMBED_BOUNDS.len() == 28);
    assert!(VERSION_BYTES.len() == 16);
    assert!(EMBED_REGION_LEN == 176);
};

#[doc(hidden)]
/// Deviation: the fields are verbatim upstream but unused in this slice's tests (only the
/// region's span is consumed internally by `cut_embed_section`).
#[allow(dead_code)]
pub struct EmbeddedRegion {
    pub start: usize,
    pub end: usize,
}

/// Upstream compares against `EMBED_REGION.len()`; deviation 6 uses `EMBED_REGION_LEN`
/// (the static is omitted so the feature-on link cannot collide with the real crate's
/// `#[no_mangle]` symbol). Everything else in this function is byte-identical.
#[doc(hidden)]
pub fn cut_embed_section(bin_bytes: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>, EmbeddedRegion)> {
    let start = bin_bytes
        .windows(EMBED_BOUNDS.len())
        .position(|window| window == EMBED_BOUNDS)
        .ok_or_else(|| anyhow::anyhow!("failed to find embed bounds start"))?;
    let end = bin_bytes
        .windows(EMBED_BOUNDS.len())
        .rposition(|window| window == EMBED_BOUNDS)
        .ok_or_else(|| anyhow::anyhow!("failed to find embed bounds end"))?
        + EMBED_BOUNDS.len();
    if end as i128 - start as i128 != EMBED_REGION_LEN as i128 {
        return Err(anyhow::anyhow!("invalid embed section size"));
    }
    let mut out = bin_bytes.to_vec();
    let embed_region = out.drain(start..end).collect::<Vec<_>>();
    Ok((out, embed_region, EmbeddedRegion { start, end }))
}

// ===== vendored from src/patch.rs =====

/// Upstream derives serde too; dropped here (see the Version note).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchInfo {
    pub version: Version,
    pub size: u64,
    pub hash: [u8; 32],
    pub signature: Signature,
}

/// Deviation 5: upstream keeps these fields private; the tests construct bundles.
#[derive(Debug, Clone)]
pub struct Patch {
    pub info: PatchInfo,
    pub data: Vec<u8>,
}

impl Patch {
    /// Deviation 2: the owner key is injected where upstream reads its compiled-in global.
    /// Everything from the `let (data_no_embed, ..)` cut to the final size check is upstream's
    /// verify body, byte-identical.
    pub fn verify_with_owner(&self, owner: &ed25519_dalek::VerifyingKey) -> anyhow::Result<()> {
        let data_stripped = self.data.as_slice();

        let (data_no_embed, _, _) = cut_embed_section(data_stripped)?;

        let mut data_hasher = sha2::Sha512::new();
        data_hasher.update(&data_no_embed);
        let data_hash: [u8; 32] = data_hasher.finalize()[..32].try_into()?;

        let mut sign_hash = sha2::Sha512::new();
        sign_hash.update(self.info.version.to_string());
        sign_hash.update(data_hash);
        sign_hash.update((data_no_embed.len() as u64).to_le_bytes());
        let sign_hash = sign_hash.finalize();

        owner.verify_strict(&sign_hash, &self.info.signature)?;

        if data_hash != self.info.hash {
            anyhow::bail!("data hash mismatch");
        }

        if data_no_embed.len() as u64 != self.info.size {
            anyhow::bail!("data size mismatch");
        }

        Ok(())
    }
}
