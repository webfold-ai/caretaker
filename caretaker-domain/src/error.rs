//! Compatibility facade over canonical workfold error.
pub use workfold::change::error::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_includes_value() {
        let err = DomainError::InvalidId {
            kind: "ChangeId",
            value: "nope".to_owned(),
        };
        let msg = err.to_string();
        assert!(msg.contains("ChangeId"));
        assert!(msg.contains("nope"));
    }
}
