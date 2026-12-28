//! Opt-in admission for a host-owned Invokr refresh endpoint. Invokr remains
//! the only clock; this module has no network, scheduler, store or publication.
//! Caller must serialize and durably claim the shared anonymous-source slot
//! before collecting; the prior receipt must be the trusted latest receipt
//! for that source budget, not a per-repository or caller-supplied value.
use super::{catalog_valid, Coverage, CuratedRepo, ReadError, Report, FRESH_SECONDS};
use serde_json::Value;

pub const CRON_UTC: &str = "0 * * * *";
pub const TIMEZONE: &str = "UTC";
const QUIET_SECONDS: u64 = 3600;
const SOURCE: &str = "caretaker:issue-scout:github-public";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    CompleteBoundedWindow,
    Partial,
    RateLimited,
    Unavailable,
    ScopeChanged,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    catalog: CuratedRepo,
    started_at: u64,
    finished: Option<(u64, Outcome)>,
}
impl Attempt {
    pub fn idempotency_key(&self) -> String {
        format!("{SOURCE}:utc-hour:{}", self.started_at / QUIET_SECONDS)
    }
    pub fn started_at(&self) -> u64 {
        self.started_at
    }
    pub fn repository_id(&self) -> u64 {
        self.catalog.repository_id
    }
    pub fn finished(&self) -> Option<(u64, Outcome)> {
        self.finished
    }
}
/// Trusted durable journal read, not an external request field.
#[derive(Debug, Clone, Copy)]
pub enum Prior<'a> {
    VerifiedEmpty,
    Latest(&'a Attempt),
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    Disabled,
    InvalidCatalog,
    UnknownJournal,
    PendingAttempt,
    ClockRegression,
    QuietPeriod,
}
/// No I/O. Global anonymous-source budget deliberately permits at most one
/// bounded collection per rolling hour, shared across all reviewed repos;
/// even a failed/partial read consumes the slot. This is not a guarantee of
/// provider quota (other software may share egress). Do not register a new
/// job in the existing per-repo maintenance list.
pub fn admit(
    enabled_by_operator: bool,
    current: &CuratedRepo,
    now: u64,
    prior: Prior<'_>,
) -> Result<Attempt, Hold> {
    if !enabled_by_operator {
        return Err(Hold::Disabled);
    }
    if !catalog_valid(current, now) {
        return Err(Hold::InvalidCatalog);
    }
    match prior {
        Prior::Unknown => return Err(Hold::UnknownJournal),
        Prior::VerifiedEmpty => {}
        Prior::Latest(old) => {
            if now < old.started_at {
                return Err(Hold::ClockRegression);
            }
            let (ended, _) = old.finished.ok_or(Hold::PendingAttempt)?;
            if ended < old.started_at || now < ended {
                return Err(Hold::ClockRegression);
            }
            if now - ended < QUIET_SECONDS || now / QUIET_SECONDS == old.started_at / QUIET_SECONDS
            {
                return Err(Hold::QuietPeriod);
            }
        }
    }
    Ok(Attempt {
        catalog: current.clone(),
        started_at: now,
        finished: None,
    })
}
#[derive(Debug)]
pub struct Candidate {
    /// Exact native byte-integrity envelope; not a signature or publication.
    pub envelope: Value,
    pub expires_at: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishError {
    AlreadyFinished,
    ClockRegression,
}

/// Finish the exact persisted pending attempt. Only a complete bounded report
/// with unchanged, still-fresh reviewed authority and source clock can stage
/// a candidate. Partial/rate-limited/unavailable never renew old evidence.
/// Caller must persist the returned receipt (CAS against the pending receipt)
/// before considering a separate operator-reviewed publication.
pub fn finish(
    mut attempt: Attempt,
    current: &CuratedRepo,
    now: u64,
    observed: Result<&Report, ReadError>,
) -> Result<(Attempt, Option<Candidate>), FinishError> {
    if attempt.finished.is_some() {
        return Err(FinishError::AlreadyFinished);
    }
    if now < attempt.started_at {
        return Err(FinishError::ClockRegression);
    }
    let mut candidate = None;
    let outcome = if current != &attempt.catalog {
        Outcome::ScopeChanged
    } else if !catalog_valid(current, now) || now - attempt.started_at > FRESH_SECONDS {
        Outcome::Unavailable
    } else {
        match observed {
            Err(ReadError::RateLimited) => Outcome::RateLimited,
            Err(ReadError::ScopeChanged) => Outcome::ScopeChanged,
            Err(_) => Outcome::Unavailable,
            Ok(report) if report.catalog != attempt.catalog => Outcome::ScopeChanged,
            Ok(report) if report.observed_at < attempt.started_at || report.observed_at > now => {
                Outcome::Unavailable
            }
            Ok(report) => match report.discovery {
                Coverage::RateLimited => Outcome::RateLimited,
                Coverage::Unavailable => Outcome::Unavailable,
                Coverage::Partial => Outcome::Partial,
                Coverage::Complete => {
                    let end = report
                        .observed_at
                        .min(current.policy_observed_at)
                        .saturating_add(FRESH_SECONDS);
                    match report.export(current, now) {
                        Ok(envelope) if now < end => {
                            candidate = Some(Candidate {
                                envelope,
                                expires_at: end,
                            });
                            Outcome::CompleteBoundedWindow
                        }
                        Err(ReadError::ScopeChanged) => Outcome::ScopeChanged,
                        Err(ReadError::RateLimited) => Outcome::RateLimited,
                        _ => Outcome::Unavailable,
                    }
                }
            },
        }
    };
    attempt.finished = Some((now, outcome));
    Ok((attempt, candidate))
}

#[cfg(test)]
mod tests {
    use super::*;
    const T: u64 = 1_800_000_000;
    fn catalog(t: u64, id: u64) -> CuratedRepo {
        CuratedRepo {
            catalog_scope: "local-review".into(),
            owner: "example".into(),
            name: "project".into(),
            repository_id: id,
            ordinary_labels: vec!["good first issue".into()],
            policy_observed_at: t,
        }
    }
    fn report(c: &CuratedRepo, t: u64, discovery: Coverage) -> Report {
        Report {
            catalog: c.clone(),
            observed_at: t,
            discovery,
            contributions: vec![],
        }
    }
    #[test]
    fn disabled_unknown_stale_and_future_refuse() {
        let c = catalog(T, 1);
        assert_eq!(
            admit(false, &c, T, Prior::VerifiedEmpty),
            Err(Hold::Disabled)
        );
        assert_eq!(
            admit(true, &c, T, Prior::Unknown),
            Err(Hold::UnknownJournal)
        );
        assert_eq!(
            admit(true, &c, T + 901, Prior::VerifiedEmpty),
            Err(Hold::InvalidCatalog)
        );
        assert_eq!(
            admit(true, &c, T - 1, Prior::VerifiedEmpty),
            Err(Hold::InvalidCatalog)
        );
    }
    #[test]
    fn shared_slot_and_pending_not_per_repo() {
        let a = catalog(T, 1);
        let b = catalog(T, 2);
        let x = admit(true, &a, T, Prior::VerifiedEmpty).unwrap();
        let y = admit(true, &b, T, Prior::VerifiedEmpty).unwrap();
        assert_eq!(x.idempotency_key(), y.idempotency_key());
        assert_eq!(
            admit(true, &b, T, Prior::Latest(&x)),
            Err(Hold::PendingAttempt)
        );
        let (done, _) = finish(x, &a, T + 30, Err(ReadError::RateLimited)).unwrap();
        assert_eq!(done.finished(), Some((T + 30, Outcome::RateLimited)));
        let b = catalog(T + 3600, 2);
        assert_eq!(
            admit(true, &b, T + 3600, Prior::Latest(&done)),
            Err(Hold::QuietPeriod)
        );
        let next = admit(true, &b, T + 3630, Prior::Latest(&done)).unwrap();
        assert_ne!(next.idempotency_key(), done.idempotency_key());
    }
    #[test]
    fn complete_keeps_earliest_expiry_and_exact_native_bytes() {
        let c = catalog(T - 100, 1);
        let a = admit(true, &c, T, Prior::VerifiedEmpty).unwrap();
        let r = report(&c, T + 5, Coverage::Complete);
        let (done, candidate) = finish(a, &c, T + 6, Ok(&r)).unwrap();
        let candidate = candidate.unwrap();
        assert_eq!(candidate.expires_at, T + 800);
        assert_eq!(candidate.envelope, r.export(&c, T + 6).unwrap());
        assert_eq!(
            done.finished(),
            Some((T + 6, Outcome::CompleteBoundedWindow))
        );
        assert_eq!(
            finish(done, &c, T + 7, Ok(&r)).unwrap_err(),
            FinishError::AlreadyFinished
        );
    }
    #[test]
    fn partial_rate_unavailable_never_stage() {
        let c = catalog(T, 1);
        for (coverage, outcome) in [
            (Coverage::Partial, Outcome::Partial),
            (Coverage::RateLimited, Outcome::RateLimited),
            (Coverage::Unavailable, Outcome::Unavailable),
        ] {
            let a = admit(true, &c, T, Prior::VerifiedEmpty).unwrap();
            let r = report(&c, T, coverage);
            let (done, v) = finish(a, &c, T + 5, Ok(&r)).unwrap();
            assert!(v.is_none());
            assert_eq!(done.finished(), Some((T + 5, outcome)));
        }
    }
    #[test]
    fn mismatched_review_or_stale_evidence_refuses() {
        let c = catalog(T, 1);
        let r = report(&c, T, Coverage::Complete);
        for (other, now, outcome) in [
            (catalog(T + 1, 1), T + 5, Outcome::ScopeChanged),
            (catalog(T, 2), T + 5, Outcome::ScopeChanged),
            (c.clone(), T + 900, Outcome::Unavailable),
        ] {
            let a = admit(true, &c, T, Prior::VerifiedEmpty).unwrap();
            let (done, v) = finish(a, &other, now, Ok(&r)).unwrap();
            assert!(v.is_none());
            assert_eq!(done.finished(), Some((now, outcome)));
        }
        let a = admit(true, &c, T, Prior::VerifiedEmpty).unwrap();
        let r = report(&c, T - 1, Coverage::Complete);
        let (done, v) = finish(a, &c, T + 5, Ok(&r)).unwrap();
        assert!(v.is_none());
        assert_eq!(done.finished(), Some((T + 5, Outcome::Unavailable)));
    }
    #[test]
    fn trusted_receipt_roundtrip_keeps_pending_and_terminal_state() {
        let c = catalog(T, 1);
        let a = admit(true, &c, T, Prior::VerifiedEmpty).unwrap();
        let bytes = serde_json::to_vec(&a).unwrap();
        let replay: Attempt = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(a, replay);
        assert_eq!(
            admit(true, &c, T + 1, Prior::Latest(&replay)),
            Err(Hold::PendingAttempt)
        );
        let (done, _) = finish(replay, &c, T + 5, Err(ReadError::Unavailable)).unwrap();
        let bytes = serde_json::to_vec(&done).unwrap();
        let replay: Attempt = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(done, replay);
        assert_eq!(replay.finished(), Some((T + 5, Outcome::Unavailable)));
        let mut invalid = serde_json::to_value(replay).unwrap();
        invalid["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Attempt>(invalid).is_err());
    }
    #[test]
    fn clock_rollback_does_not_settle() {
        let c = catalog(T, 1);
        let a = admit(true, &c, T, Prior::VerifiedEmpty).unwrap();
        assert_eq!(
            finish(a, &c, T - 1, Err(ReadError::Unavailable)).unwrap_err(),
            FinishError::ClockRegression
        );
    }
}
