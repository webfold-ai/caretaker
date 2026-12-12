//! Preview deployments: per-branch (or per-fork-PR) hostnames and the TTL that reaps them.
//!
//! The hostname is `<project>--<key>.<base_domain>` (e.g. `site--feat-login.tascloud.dev`). DNS
//! labels are at most 63 bytes and lossy slugging maps different branches to the same label
//! (`feat/a_b` and `feat/a-b`), so any label that was altered or truncated gets a short hash of
//! the original appended. Two distinct branches therefore never share a hostname.

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};

/// How long a preview lives after its last build (`pages-v0-schema`: 7 days).
pub const PREVIEW_TTL: Duration = Duration::days(7);

const PROJECT_LABEL_CAP: usize = 24;
const KEY_LABEL_CAP: usize = 35;

/// A DNS-safe label of at most `cap` bytes from arbitrary text.
#[must_use]
pub fn dns_label(raw: &str, cap: usize) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = true; // suppress leading dashes
    for c in raw.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out.push('x');
    }
    let lossy = out != raw;
    if lossy || out.len() > cap {
        let suffix = &hex::encode(Sha256::digest(raw.as_bytes()))[..6];
        let keep = cap.saturating_sub(7); // "-" + 6 hex
        out.truncate(keep);
        while out.ends_with('-') {
            out.pop();
        }
        if out.is_empty() {
            out.push('x');
        }
        out.push('-');
        out.push_str(suffix);
    }
    out
}

/// The preview key for a same-repo branch.
#[must_use]
pub fn branch_key(branch: &str) -> String {
    format!("b:{branch}")
}

/// The preview key for fork PR number `n`. Forks get their own namespace (the `:` makes the label
/// lossy, so it always carries a hash) so a fork branch named like a real branch can never take
/// over its preview.
#[must_use]
pub fn fork_pr_key(n: u64) -> String {
    format!("pr:{n}")
}

/// `<project>--<key>.<base_domain>`; both parts are slugged independently.
#[must_use]
pub fn hostname(project: &str, key: &str, base_domain: &str) -> String {
    let key_label = dns_label(key.strip_prefix("b:").unwrap_or(key), KEY_LABEL_CAP);
    format!(
        "{}--{}.{}",
        dns_label(project, PROJECT_LABEL_CAP),
        key_label,
        base_domain.trim_matches('.')
    )
}

/// When a preview built at `last_built` expires.
#[must_use]
pub fn expires_at(last_built: DateTime<Utc>) -> DateTime<Utc> {
    last_built + PREVIEW_TTL
}

/// Whether the sweeper should reap it. Expiry is enforced externally (INV-19), never by the
/// preview itself.
#[must_use]
pub fn is_expired(last_built: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now >= expires_at(last_built)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn clean_names_are_kept_readable() {
        assert_eq!(dns_label("feat-login", 35), "feat-login");
        assert_eq!(
            hostname("site", &branch_key("main"), "tascloud.dev"),
            "site--main.tascloud.dev"
        );
    }

    #[test]
    fn lossy_slugging_cannot_collide() {
        let a = dns_label("feat/a_b", 35);
        let b = dns_label("feat/a-b", 35);
        assert_ne!(a, b, "different branches must not share a label");
        assert!(a.starts_with("feat-a-b-"));
    }

    #[test]
    fn labels_never_exceed_the_dns_limit() {
        let long = "x".repeat(200);
        let h = hostname(&long, &branch_key(&long), "tascloud.dev");
        let first = h.split('.').next().unwrap_or("");
        assert!(first.len() <= 63, "{first} is {} bytes", first.len());
        assert!(h.ends_with(".tascloud.dev"));
        assert_ne!(dns_label(&"y".repeat(200), 35), dns_label(&long, 35));
    }

    #[test]
    fn labels_are_valid_dns() {
        for raw in ["", "---", "A B C", "ünï/cödé", "feat/Ω", "-x-", "a..b"] {
            let l = dns_label(raw, 35);
            assert!(!l.is_empty());
            assert!(
                l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{raw:?} -> {l}"
            );
            assert!(!l.starts_with('-') && !l.ends_with('-'), "{raw:?} -> {l}");
        }
    }

    #[test]
    fn fork_prs_cannot_take_over_a_branch_preview() {
        let branch = hostname("site", &branch_key("pr-7"), "tascloud.dev");
        let fork = hostname("site", &fork_pr_key(7), "tascloud.dev");
        assert_ne!(branch, fork);
    }

    #[test]
    fn ttl_is_seven_days_and_enforced_by_the_sweeper_clock() {
        let t0 = Utc
            .with_ymd_and_hms(2026, 10, 1, 0, 0, 0)
            .single()
            .unwrap_or_default();
        assert!(!is_expired(t0, t0 + Duration::days(6)));
        assert!(is_expired(t0, t0 + Duration::days(7)));
    }
}
