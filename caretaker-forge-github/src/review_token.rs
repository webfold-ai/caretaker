//! A review credential may read objects and write draft PRs in one repository.
//! Reject a broader response even if the request itself was narrow.
use serde_json::Value;
pub(crate) fn scoped(v: &Value, id: u64) -> bool {
    let Some(repos) = v["repositories"].as_array() else {
        return false;
    };
    let Some(p) = v["permissions"].as_object() else {
        return false;
    };
    id != 0
        && repos.len() == 1
        && repos[0]["id"].as_u64() == Some(id)
        && v["repository_selection"] == "selected"
        && v["permissions"]["contents"] == "read"
        && v["permissions"]["pull_requests"] == "write"
        && p.iter().all(|(key, value)| match key.as_str() {
            "metadata" | "contents" => value == "read",
            "pull_requests" => value == "write",
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn refuses_broad_unconfirmed_or_cross_repo_tokens() {
        let v = json!({"repositories":[{"id":42}],"repository_selection":"selected",
            "permissions":{"contents":"read","metadata":"read","pull_requests":"write"}});
        assert!(scoped(&v, 42));
        assert!(!scoped(&v, 43));
        for (field, value) in [
            ("repository_selection", json!("all")),
            ("repositories", Value::Null),
            ("repositories", json!([{"id":42},{"id":44}])),
            (
                "permissions",
                json!({"contents":"write","pull_requests":"write"}),
            ),
            (
                "permissions",
                json!({"contents":"read","pull_requests":"write","actions":"write"}),
            ),
        ] {
            let mut denied = v.clone();
            denied[field] = value;
            assert!(!scoped(&denied, 42));
        }
    }
}
