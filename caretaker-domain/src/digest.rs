//! Strongly-typed content digests with explicit algorithm metadata.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Algorithm a digest was produced with. Pinned at every storage site;
/// never inferred from length alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    pub fn hex_len(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha384 => 96,
            Self::Sha512 => 128,
        }
    }
}

impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        };
        f.write_str(s)
    }
}

/// Hex-prefixed content digest. Format: `<algorithm>:<hex>`.
///
/// ```text
/// sha256:9f1d6c3b…
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digest(pub String);

impl Digest {
    pub fn parse_prefix(s: &str) -> Option<(DigestAlgorithm, &str)> {
        let (algo, hex) = s.split_once(':')?;
        let algorithm = match algo {
            "sha256" => DigestAlgorithm::Sha256,
            "sha384" => DigestAlgorithm::Sha384,
            "sha512" => DigestAlgorithm::Sha512,
            _ => return None,
        };
        Some((algorithm, hex))
    }

    pub fn sha256_hex(hex: &str) -> Self {
        Self(format!("sha256:{hex}"))
    }

    pub fn algorithm(&self) -> Option<DigestAlgorithm> {
        Self::parse_prefix(&self.0).map(|(a, _)| a)
    }

    pub fn hex(&self) -> Option<&str> {
        Self::parse_prefix(&self.0).map(|(_, h)| h)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trip() {
        let d = Digest::sha256_hex("9f1d6c");
        assert_eq!(d.algorithm(), Some(DigestAlgorithm::Sha256));
        assert_eq!(d.hex(), Some("9f1d6c"));
        assert_eq!(d.to_string(), "sha256:9f1d6c");
    }

    #[test]
    fn rejects_no_colon() {
        let d = Digest("nocolon".to_owned());
        assert_eq!(d.algorithm(), None);
        assert_eq!(d.hex(), None);
    }
}
