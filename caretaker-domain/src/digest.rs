//! Compatibility facade over canonical workfold digest.
pub use workfold::change::digest::*;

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
