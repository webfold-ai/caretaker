//! Build-slot gate: decides whether this box can start one more capped cargo build.
//!
//! Replaces the resource gate of `~/.local/bin/cargo-slot` (bash). That script refused to start while swap
//! *occupancy* exceeded 13500 MB, but builds run in a systemd scope with `MemorySwapMax=256M`, so pages
//! that other processes parked in swap long ago cannot slow them down. Occupancy is not pressure. What
//! hurts a build is **churn** (pages moving in and out of swap right now) and **no room left to swap**.
//!
//! The gate is a pure function, [`evaluate`], over a [`Readings`] struct and [`Thresholds`]. The readings
//! are parsed from `/proc/meminfo` ([`parse_meminfo`]), two samples of `/proc/vmstat` taken a short window
//! apart ([`parse_vmstat`], [`churn_kb_s`]) and `df` ([`parse_df_avail_mb`]). It fails when any of:
//!
//! 1. free disk is below `min_disk_mb` (default 8000);
//! 2. `MemAvailable` is below `min_mem_mb` (default 3800);
//! 3. swap-in plus swap-out exceeds `max_churn_kb_s` (default 2048 KB/s);
//! 4. swap is nearly full: used swap is above `SwapTotal - 768 MB` (or above `CARGO_SLOT_MAX_SWAP_MB`).
//!
//! The thresholds for disk, memory and swap headroom are the owner's. The 2048 KB/s churn default is a
//! choice, not a fitted value: the box was measured at 20-350 KB/s swap-in while healthy, so it leaves
//! about six times that before the gate calls it thrashing. It is the knob to change if that proves wrong.

use std::fmt;

use thiserror::Error;

/// Exit code for "could not start in time" (the bash script's contract, kept).
pub const EXIT_NOT_STARTED: u8 = 75;
/// Lock file of the single build slot.
pub const LOCK_PATH: &str = "/var/tmp/ufp-cargo.lock";
/// `/proc/vmstat` counts pages; this box is x86_64, 4 KiB pages.
pub const PAGE_KB: u64 = 4;

/// What the box looked like at one instant. Sizes are MB (MiB), churn is KB per second.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Readings {
    pub disk_free_mb: u64,
    pub mem_available_mb: u64,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    /// Swap-in plus swap-out over the sampling window.
    pub swap_churn_kb_s: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub min_disk_mb: u64,
    pub min_mem_mb: u64,
    pub max_churn_kb_s: f64,
    /// Swap counts as nearly full when fewer than this many MB are free.
    pub swap_headroom_mb: u64,
    /// `CARGO_SLOT_MAX_SWAP_MB`: absolute cap on used swap. `None` = `swap_total - swap_headroom`.
    pub max_swap_mb: Option<u64>,
    pub wait_s: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            min_disk_mb: 8000,
            min_mem_mb: 3800,
            max_churn_kb_s: 2048.0,
            swap_headroom_mb: 768,
            max_swap_mb: None,
            wait_s: 3600,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SlotError {
    #[error("{name}={value:?} is not a non-negative number")]
    BadEnv { name: &'static str, value: String },
    #[error("{what} not found in {source_name}")]
    Missing {
        what: &'static str,
        source_name: &'static str,
    },
    #[error("cannot read the free-disk column from `df` output: {0:?}")]
    BadDf(String),
}

impl Thresholds {
    /// Defaults overridden by the `CARGO_SLOT_*` knobs. `get` is `std::env::var(..).ok()` in the binary.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, SlotError> {
        fn num(name: &'static str, v: Option<String>) -> Result<Option<f64>, SlotError> {
            match v {
                None => Ok(None),
                Some(s) => match s.trim().parse::<f64>() {
                    Ok(n) if n >= 0.0 && n.is_finite() => Ok(Some(n)),
                    _ => Err(SlotError::BadEnv { name, value: s }),
                },
            }
        }
        let mut t = Self::default();
        if let Some(n) = num("CARGO_SLOT_MIN_MEM_MB", get("CARGO_SLOT_MIN_MEM_MB"))? {
            t.min_mem_mb = n as u64;
        }
        if let Some(n) = num("CARGO_SLOT_MIN_DISK_MB", get("CARGO_SLOT_MIN_DISK_MB"))? {
            t.min_disk_mb = n as u64;
        }
        if let Some(n) = num("CARGO_SLOT_WAIT_S", get("CARGO_SLOT_WAIT_S"))? {
            t.wait_s = n as u64;
        }
        if let Some(n) = num("CARGO_SLOT_MAX_CHURN", get("CARGO_SLOT_MAX_CHURN"))? {
            t.max_churn_kb_s = n;
        }
        if let Some(n) = num("CARGO_SLOT_MAX_SWAP_MB", get("CARGO_SLOT_MAX_SWAP_MB"))? {
            t.max_swap_mb = Some(n as u64);
        }
        Ok(t)
    }

    /// Used-swap ceiling in MB for this box.
    pub fn swap_ceiling_mb(&self, swap_total_mb: u64) -> u64 {
        self.max_swap_mb
            .unwrap_or_else(|| swap_total_mb.saturating_sub(self.swap_headroom_mb))
    }
}

/// One failing condition, with the numbers that failed it.
#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    Disk {
        free_mb: u64,
        min_mb: u64,
    },
    Memory {
        available_mb: u64,
        min_mb: u64,
    },
    SwapChurn {
        kb_s: f64,
        max_kb_s: f64,
    },
    SwapNearlyFull {
        used_mb: u64,
        total_mb: u64,
        ceiling_mb: u64,
    },
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Block::Disk { free_mb, min_mb } => {
                write!(f, "free disk {free_mb} MB < {min_mb} MB (CARGO_SLOT_MIN_DISK_MB)")
            }
            Block::Memory { available_mb, min_mb } => write!(
                f,
                "available memory {available_mb} MB < {min_mb} MB (CARGO_SLOT_MIN_MEM_MB)"
            ),
            Block::SwapChurn { kb_s, max_kb_s } => write!(
                f,
                "swap churn {kb_s:.0} KB/s > {max_kb_s:.0} KB/s: the box is thrashing (CARGO_SLOT_MAX_CHURN)"
            ),
            Block::SwapNearlyFull { used_mb, total_mb, ceiling_mb } => write!(
                f,
                "swap nearly full: {used_mb} MB used of {total_mb} MB, ceiling {ceiling_mb} MB (CARGO_SLOT_MAX_SWAP_MB)"
            ),
        }
    }
}

/// The gate. Empty result = the box can carry one more capped build. Every failing condition is
/// reported, in the order disk, memory, swap-full, churn, so a wait line never hides a second cause.
pub fn evaluate(r: &Readings, t: &Thresholds) -> Vec<Block> {
    let mut blocks = Vec::new();
    if r.disk_free_mb < t.min_disk_mb {
        blocks.push(Block::Disk {
            free_mb: r.disk_free_mb,
            min_mb: t.min_disk_mb,
        });
    }
    if r.mem_available_mb < t.min_mem_mb {
        blocks.push(Block::Memory {
            available_mb: r.mem_available_mb,
            min_mb: t.min_mem_mb,
        });
    }
    let ceiling_mb = t.swap_ceiling_mb(r.swap_total_mb);
    if r.swap_used_mb > ceiling_mb {
        blocks.push(Block::SwapNearlyFull {
            used_mb: r.swap_used_mb,
            total_mb: r.swap_total_mb,
            ceiling_mb,
        });
    }
    if r.swap_churn_kb_s > t.max_churn_kb_s {
        blocks.push(Block::SwapChurn {
            kb_s: r.swap_churn_kb_s,
            max_kb_s: t.max_churn_kb_s,
        });
    }
    blocks
}

/// Joined text for one wait line.
pub fn describe(blocks: &[Block]) -> String {
    blocks.iter().map(Block::to_string).collect::<Vec<_>>().join("; ")
}

/// `(MemAvailable, SwapTotal, SwapFree)` in MB from `/proc/meminfo` text.
pub fn parse_meminfo(text: &str) -> Result<(u64, u64, u64), SlotError> {
    let kb = |key: &'static str| -> Result<u64, SlotError> {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
            .ok_or(SlotError::Missing {
                what: key,
                source_name: "/proc/meminfo",
            })
    };
    Ok((
        kb("MemAvailable")? / 1024,
        kb("SwapTotal")? / 1024,
        kb("SwapFree")? / 1024,
    ))
}

/// `(pswpin, pswpout)` page counters from `/proc/vmstat` text.
pub fn parse_vmstat(text: &str) -> Result<(u64, u64), SlotError> {
    let get = |key: &'static str| -> Result<u64, SlotError> {
        text.lines()
            .find_map(|l| {
                let mut it = l.split_whitespace();
                (it.next()? == key).then(|| it.next()?.parse::<u64>().ok())?
            })
            .ok_or(SlotError::Missing {
                what: key,
                source_name: "/proc/vmstat",
            })
    };
    Ok((get("pswpin")?, get("pswpout")?))
}

/// Swap-in plus swap-out in KB/s between two `(pswpin, pswpout)` samples `secs` apart. A counter that
/// went backwards (reset) counts as zero movement.
pub fn churn_kb_s(before: (u64, u64), after: (u64, u64), secs: f64) -> f64 {
    if secs <= 0.0 {
        return 0.0;
    }
    let pages = after.0.saturating_sub(before.0) + after.1.saturating_sub(before.1);
    (pages * PAGE_KB) as f64 / secs
}

/// Free MB from `df -m --output=avail <path>` (header line, then the number).
pub fn parse_df_avail_mb(output: &str) -> Result<u64, SlotError> {
    output
        .lines()
        .rev()
        .find_map(|l| l.trim().trim_end_matches('M').parse::<u64>().ok())
        .ok_or_else(|| SlotError::BadDf(output.trim().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A healthy box shaped like the one that blocked 6+ workers: 16109 MB swap, most of it stale.
    fn healthy() -> Readings {
        Readings {
            disk_free_mb: 16_867,
            mem_available_mb: 5_200,
            swap_total_mb: 16_109,
            swap_used_mb: 9_000,
            swap_churn_kb_s: 120.0,
        }
    }

    fn kinds(b: &[Block]) -> Vec<&'static str> {
        b.iter()
            .map(|b| match b {
                Block::Disk { .. } => "disk",
                Block::Memory { .. } => "mem",
                Block::SwapChurn { .. } => "churn",
                Block::SwapNearlyFull { .. } => "swapfull",
            })
            .collect()
    }

    #[test]
    fn table() {
        let t = Thresholds::default();
        let cases: Vec<(&str, Readings, Vec<&str>)> = vec![
            ("healthy passes", healthy(), vec![]),
            (
                // the incident: 14 GB parked in swap, almost no movement. The old gate refused this.
                "stale swap, low churn passes",
                Readings {
                    swap_used_mb: 14_000,
                    swap_churn_kb_s: 40.0,
                    ..healthy()
                },
                vec![],
            ),
            (
                "thrashing blocks",
                Readings {
                    swap_used_mb: 9_000,
                    swap_churn_kb_s: 30_000.0,
                    ..healthy()
                },
                vec!["churn"],
            ),
            (
                "low disk blocks",
                Readings {
                    disk_free_mb: 7_999,
                    ..healthy()
                },
                vec!["disk"],
            ),
            (
                "low mem blocks",
                Readings {
                    mem_available_mb: 3_799,
                    ..healthy()
                },
                vec!["mem"],
            ),
            (
                // total 16109 - 768 = 15341 MB ceiling
                "swap nearly full blocks",
                Readings {
                    swap_used_mb: 15_342,
                    ..healthy()
                },
                vec!["swapfull"],
            ),
            (
                "swap at the ceiling passes",
                Readings {
                    swap_used_mb: 15_341,
                    ..healthy()
                },
                vec![],
            ),
            (
                "disk and mem exactly at the minimum pass",
                Readings {
                    disk_free_mb: 8_000,
                    mem_available_mb: 3_800,
                    ..healthy()
                },
                vec![],
            ),
            (
                "churn exactly at the maximum passes",
                Readings {
                    swap_churn_kb_s: 2_048.0,
                    ..healthy()
                },
                vec![],
            ),
            (
                "every condition failing reports all four",
                Readings {
                    disk_free_mb: 100,
                    mem_available_mb: 100,
                    swap_used_mb: 16_000,
                    swap_churn_kb_s: 99_999.0,
                    ..healthy()
                },
                vec!["disk", "mem", "swapfull", "churn"],
            ),
        ];
        for (name, r, want) in cases {
            assert_eq!(kinds(&evaluate(&r, &t)), want, "{name}");
        }
    }

    #[test]
    fn explicit_swap_cap_replaces_the_derived_ceiling() {
        let t = Thresholds {
            max_swap_mb: Some(15_500),
            ..Thresholds::default()
        };
        let r = Readings {
            swap_used_mb: 15_474,
            ..healthy()
        };
        assert!(evaluate(&r, &t).is_empty());
        let r = Readings {
            swap_used_mb: 15_501,
            ..healthy()
        };
        assert_eq!(kinds(&evaluate(&r, &t)), vec!["swapfull"]);
    }

    #[test]
    fn wait_line_states_the_condition_and_the_numbers() {
        let r = Readings {
            disk_free_mb: 5_000,
            swap_churn_kb_s: 9_000.0,
            ..healthy()
        };
        let line = describe(&evaluate(&r, &Thresholds::default()));
        assert!(line.contains("free disk 5000 MB < 8000 MB"), "{line}");
        assert!(line.contains("swap churn 9000 KB/s > 2048 KB/s"), "{line}");
    }

    #[test]
    fn env_knobs_override_defaults() {
        let get = |k: &str| {
            match k {
                "CARGO_SLOT_MIN_MEM_MB" => Some("4500"),
                "CARGO_SLOT_MIN_DISK_MB" => Some("9000"),
                "CARGO_SLOT_WAIT_S" => Some("60"),
                "CARGO_SLOT_MAX_CHURN" => Some("512"),
                "CARGO_SLOT_MAX_SWAP_MB" => Some("15500"),
                _ => None,
            }
            .map(str::to_owned)
        };
        let t = Thresholds::from_env(get).unwrap();
        assert_eq!(
            t,
            Thresholds {
                min_disk_mb: 9000,
                min_mem_mb: 4500,
                max_churn_kb_s: 512.0,
                swap_headroom_mb: 768,
                max_swap_mb: Some(15_500),
                wait_s: 60,
            }
        );
        assert_eq!(Thresholds::from_env(|_| None).unwrap(), Thresholds::default());
        let bad = Thresholds::from_env(|k| (k == "CARGO_SLOT_WAIT_S").then(|| "soon".to_owned()));
        assert!(matches!(
            bad,
            Err(SlotError::BadEnv {
                name: "CARGO_SLOT_WAIT_S",
                ..
            })
        ));
    }

    #[test]
    fn parses_meminfo() {
        let text = "MemTotal:       32000000 kB\nMemAvailable:    5327560 kB\nSwapTotal:      16494588 kB\nSwapFree:        1020548 kB\n";
        assert_eq!(parse_meminfo(text).unwrap(), (5202, 16107, 996));
        assert!(matches!(
            parse_meminfo("MemTotal: 1 kB\n"),
            Err(SlotError::Missing {
                what: "MemAvailable",
                ..
            })
        ));
    }

    #[test]
    fn parses_vmstat_and_computes_churn() {
        let a = "nr_free_pages 1\npswpin 1000\npswpout 5000\npgpgin 7\n";
        let b = "nr_free_pages 1\npswpin 1100\npswpout 5050\npgpgin 9\n";
        let (pa, pb) = (parse_vmstat(a).unwrap(), parse_vmstat(b).unwrap());
        assert_eq!((pa, pb), ((1000, 5000), (1100, 5050)));
        // 150 pages * 4 KB over 2 s
        assert_eq!(churn_kb_s(pa, pb, 2.0), 300.0);
        assert_eq!(churn_kb_s(pb, pa, 2.0), 0.0);
        assert_eq!(churn_kb_s(pa, pb, 0.0), 0.0);
        assert!(parse_vmstat("pswpin 1\n").is_err());
    }

    #[test]
    fn parses_df() {
        assert_eq!(parse_df_avail_mb("   Avail\n   16867\n").unwrap(), 16867);
        assert_eq!(parse_df_avail_mb("Avail\n16867M\n").unwrap(), 16867);
        assert!(parse_df_avail_mb("Avail\n").is_err());
    }
}
