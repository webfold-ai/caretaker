//! Compatibility facade over canonical workfold forge_kind.
pub use workfold::change::forge_kind::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_change_url() {
        assert_eq!(
            ProviderKind::Github.detects_native_change_url(
                "https://github.com",
                "webfold-ai",
                "caretaker",
                "42"
            ),
            "https://github.com/webfold-ai/caretaker/pull/42"
        );
        assert_eq!(
            ProviderKind::Gitlab.detects_native_change_url(
                "https://gitlab.example.internal",
                "platform",
                "telemetry-agent",
                "1842"
            ),
            "https://gitlab.example.internal/platform/telemetry-agent/-/merge_requests/1842"
        );
    }
}
