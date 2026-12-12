//! cirun-style ephemeral runners: a queued CI job claims a short-lived runner built to the
//! labels on the job, and the runner is released the moment the job finishes (or its TTL
//! passes). One runner serves exactly one job.
//!
//! Labels go on the job's `runs-on` list, e.g.
//! `runs-on: [self-hosted, tc-lane-youki, tc-cpu-4, tc-mem-8g, tc-ttl-30m]`. Labels without the
//! `tc-` prefix (`self-hosted`, `linux`) are GitHub's and are ignored; a job with no `tc-*` label
//! is not ours and is never provisioned for. An unknown `tc-*` label is an error rather than a
//! silent default, so a typo can't quietly give a job the wrong sandbox.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::lane::Lane;

/// Ceiling on any one runner's lifetime, whatever the label asks for.
pub const MAX_TTL: Duration = Duration::hours(6);
pub const DEFAULT_TTL: Duration = Duration::minutes(60);

/// Sizing and placement parsed from a job's labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerSpec {
    pub lane: Lane,
    pub cpu: u32,
    pub mem_gb: u32,
    pub disk_gb: u32,
    pub arch: String,
    pub ttl_secs: i64,
    /// GitHub-assigned job id, populated by the runner intake before the spec reaches the
    /// backend seam. The backend uses this to dedup duplicate `queued` webhooks (C4).
    /// `None` means the spec did not come from a job intake (e.g. unit tests) and no
    /// dedup is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<u64>,
}

impl Default for RunnerSpec {
    fn default() -> Self {
        Self {
            lane: Lane::OciYouki,
            cpu: 2,
            mem_gb: 4,
            disk_gb: 20,
            arch: "x86_64".into(),
            ttl_secs: DEFAULT_TTL.num_seconds(),
            job_id: None,
        }
    }
}

/// Upper bounds a pool will honour; requests above them are refused, not clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolLimits {
    pub max_cpu: u32,
    pub max_mem_gb: u32,
    pub max_disk_gb: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    #[error("no tc-* label: not a TasCloud runner job")]
    NotOurs,
    #[error("unknown runner label {0:?}")]
    Unknown(String),
    #[error("bad value in runner label {0:?}")]
    BadValue(String),
    #[error("unknown lane {0:?}")]
    UnknownLane(String),
    #[error("{what} {got} exceeds the pool limit {limit}")]
    OverLimit {
        what: &'static str,
        got: u32,
        limit: u32,
    },
    #[error("ttl exceeds the {} hour maximum", MAX_TTL.num_hours())]
    TtlTooLong,
}

fn parse_size(v: &str, label: &str) -> Result<u32, LabelError> {
    let digits = v.strip_suffix('g').unwrap_or(v);
    digits
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| LabelError::BadValue(label.to_string()))
}

fn parse_ttl(v: &str, label: &str) -> Result<i64, LabelError> {
    let (num, unit) = v.split_at(v.len().saturating_sub(1));
    let n: i64 = num
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| LabelError::BadValue(label.to_string()))?;
    match unit {
        "m" => Ok(n * 60),
        "h" => Ok(n * 3600),
        _ => Err(LabelError::BadValue(label.to_string())),
    }
}

impl RunnerSpec {
    /// Parse the labels on a queued job.
    pub fn from_labels(labels: &[String], limits: PoolLimits) -> Result<Self, LabelError> {
        let mut spec = Self::default();
        let mut ours = false;
        for l in labels {
            let Some(rest) = l.strip_prefix("tc-") else {
                continue;
            };
            ours = true;
            let (key, val) = rest
                .split_once('-')
                .ok_or_else(|| LabelError::Unknown(l.clone()))?;
            match key {
                "lane" => {
                    spec.lane = Lane::from_wire(val)
                        .ok_or_else(|| LabelError::UnknownLane(val.to_string()))?;
                }
                "cpu" => spec.cpu = parse_size(val, l)?,
                "mem" => spec.mem_gb = parse_size(val, l)?,
                "disk" => spec.disk_gb = parse_size(val, l)?,
                "arch" if matches!(val, "x86_64" | "arm64") => spec.arch = val.to_string(),
                "ttl" => spec.ttl_secs = parse_ttl(val, l)?,
                _ => return Err(LabelError::Unknown(l.clone())),
            }
        }
        if !ours {
            return Err(LabelError::NotOurs);
        }
        for (what, got, limit) in [
            ("cpu", spec.cpu, limits.max_cpu),
            ("mem_gb", spec.mem_gb, limits.max_mem_gb),
            ("disk_gb", spec.disk_gb, limits.max_disk_gb),
        ] {
            if got > limit {
                return Err(LabelError::OverLimit { what, got, limit });
            }
        }
        if spec.ttl_secs > MAX_TTL.num_seconds() {
            return Err(LabelError::TtlTooLong);
        }
        Ok(spec)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Requested,
    Provisioning,
    Ready,
    Busy,
    /// Job finished or TTL passed; the runner is being destroyed.
    Draining,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerLease {
    pub job_id: u64,
    pub project: String,
    pub spec: RunnerSpec,
    pub state: LeaseState,
    pub created_at: DateTime<Utc>,
}

impl RunnerLease {
    #[must_use]
    pub fn deadline(&self) -> DateTime<Utc> {
        self.created_at + Duration::seconds(self.spec.ttl_secs)
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    const LIMITS: PoolLimits = PoolLimits {
        max_cpu: 16,
        max_mem_gb: 64,
        max_disk_gb: 200,
    };

    fn labels(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn labels_size_the_runner() {
        let s = RunnerSpec::from_labels(
            &labels(&[
                "self-hosted",
                "linux",
                "tc-lane-firecracker",
                "tc-cpu-4",
                "tc-mem-8g",
                "tc-disk-50g",
                "tc-ttl-30m",
                "tc-arch-arm64",
            ]),
            LIMITS,
        )
        .unwrap();
        assert_eq!(s.lane, Lane::Firecracker);
        assert_eq!((s.cpu, s.mem_gb, s.disk_gb, s.ttl_secs), (4, 8, 50, 1800));
        assert_eq!(s.arch, "arm64");
    }

    #[test]
    fn a_single_tc_label_takes_the_defaults_and_youki_is_the_default_lane() {
        let s = RunnerSpec::from_labels(&labels(&["tc-cpu-2"]), LIMITS).unwrap();
        assert_eq!(s, RunnerSpec::default());
        assert_eq!(s.lane, Lane::OciYouki);
    }

    #[test]
    fn jobs_without_a_tc_label_are_not_ours() {
        assert_eq!(
            RunnerSpec::from_labels(&labels(&["self-hosted", "linux"]), LIMITS),
            Err(LabelError::NotOurs)
        );
    }

    #[test]
    fn typos_fail_closed_instead_of_defaulting() {
        for bad in [
            "tc-cpuu-4",
            "tc-lane-docker2",
            "tc-mem-0g",
            "tc-ttl-30",
            "tc-ttl-0m",
            "tc-arch-riscv",
            "tc-cpu",
        ] {
            assert!(
                RunnerSpec::from_labels(&labels(&[bad]), LIMITS).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn requests_over_the_pool_limit_or_max_ttl_are_refused_not_clamped() {
        assert!(matches!(
            RunnerSpec::from_labels(&labels(&["tc-cpu-64"]), LIMITS),
            Err(LabelError::OverLimit { what: "cpu", .. })
        ));
        assert_eq!(
            RunnerSpec::from_labels(&labels(&["tc-ttl-7h"]), LIMITS),
            Err(LabelError::TtlTooLong)
        );
        RunnerSpec::from_labels(&labels(&["tc-ttl-6h"]), LIMITS).unwrap();
    }

    // LeaseBook lifecycle tests moved to the owning fleet-lease/runnerd
    // suites. This module retains only label parsing and wire data types.
}
