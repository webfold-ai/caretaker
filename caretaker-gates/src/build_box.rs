//! Build-box gate: a machine that compiles Rust for the fleet must route rustc through sccache,
//! with a local disk cache and an explicit size cap.
//!
//! Absorbs mozilla/sccache (Apache-2.0). sccache is a compiler wrapper; cargo selects it through the
//! `RUSTC_WRAPPER` environment variable or `build.rustc-wrapper` in a cargo config file. This gate
//! evaluates a [`BuildBoxProbe`] (facts gathered on the box: environment, cargo config files, the
//! sccache config file, whether the wrapper runs, `sccache --show-stats`) and fails when:
//! * no wrapper is configured, or it is empty (which disables it), or it is not sccache;
//! * the wrapper binary does not run;
//! * there is no local disk cache directory, or no explicit size cap.
//!
//! It reports the hit rate. A non-incremental build is a warning, not a failure: sccache cannot
//! cache `-C incremental` compilations, so `CARGO_INCREMENTAL=0` is needed for hits.
//! The gate reads and runs only; it never changes `Cargo.lock`, `--locked` or the git pins.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

use crate::GateOutcome;

pub const GATE: &str = "build-box-wrapper";

/// Facts about one build box, collected by [`collect_local`] or built by hand in tests.
#[derive(Debug, Clone, Default)]
pub struct BuildBoxProbe {
    /// Relevant environment variables as seen by the runner.
    pub env: BTreeMap<String, String>,
    /// Cargo config files, nearest (highest precedence) first: `(path, contents)`.
    pub cargo_configs: Vec<(String, String)>,
    /// The sccache config file, if one exists: `(path, contents)`.
    pub sccache_config: Option<(String, String)>,
    /// Did `<wrapper> --version` succeed? `None` = not attempted.
    pub wrapper_runs: Option<bool>,
    /// Output of `sccache --show-stats --stats-format json`, if it ran.
    pub stats_json: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BuildBoxOptions {
    /// Fail when the observed hit rate is below this (0.0..=1.0). `None` = report only.
    pub min_hit_rate: Option<f64>,
}

/// Environment variables the probe reads.
pub const PROBE_ENV: [&str; 8] = [
    "RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "SCCACHE_DIR",
    "SCCACHE_CACHE_SIZE",
    "SCCACHE_CONF",
    "SCCACHE_BUCKET",
    "CARGO_INCREMENTAL",
    "CARGO_HOME",
];

/// Where cargo would look for config, nearest first, given the working directory and `CARGO_HOME`.
pub fn cargo_config_paths(
    cwd: &Path,
    cargo_home: Option<&Path>,
    home: Option<&Path>,
) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut dir = Some(cwd);
    while let Some(d) = dir {
        out.push(d.join(".cargo").join("config.toml"));
        out.push(d.join(".cargo").join("config"));
        dir = d.parent();
    }
    let ch = cargo_home
        .map(Path::to_path_buf)
        .or_else(|| home.map(|h| h.join(".cargo")));
    if let Some(ch) = ch {
        out.push(ch.join("config.toml"));
        out.push(ch.join("config"));
    }
    out
}

/// Gather the probe from the machine this process runs on.
pub fn collect_local(cwd: &Path) -> BuildBoxProbe {
    let mut probe = BuildBoxProbe::default();
    for k in PROBE_ENV {
        if let Ok(v) = std::env::var(k) {
            probe.env.insert(k.to_owned(), v);
        }
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let cargo_home = std::env::var_os("CARGO_HOME").map(std::path::PathBuf::from);
    for p in cargo_config_paths(cwd, cargo_home.as_deref(), home.as_deref()) {
        if let Ok(text) = std::fs::read_to_string(&p) {
            probe.cargo_configs.push((p.display().to_string(), text));
        }
    }
    let conf_path = probe
        .env
        .get("SCCACHE_CONF")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            let xdg = std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from);
            xdg.or_else(|| home.as_ref().map(|h| h.join(".config")))
                .map(|c| c.join("sccache").join("config"))
        });
    if let Some(p) = conf_path {
        if let Ok(text) = std::fs::read_to_string(&p) {
            probe.sccache_config = Some((p.display().to_string(), text));
        }
    }
    if let Some(wrapper) = effective_wrapper(&probe).filter(|w| !w.is_empty()) {
        probe.wrapper_runs = Some(
            Command::new(&wrapper)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false),
        );
        if probe.wrapper_runs == Some(true) {
            probe.stats_json = Command::new(&wrapper)
                .args(["--show-stats", "--stats-format", "json"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok());
        }
    }
    probe
}

/// The wrapper cargo would use: environment first, then the nearest config file that sets it.
/// `Some("")` means explicitly disabled.
pub fn effective_wrapper(probe: &BuildBoxProbe) -> Option<String> {
    for key in ["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"] {
        if let Some(v) = probe.env.get(key) {
            return Some(v.clone());
        }
    }
    for (_, text) in &probe.cargo_configs {
        let Ok(doc) = text.parse::<toml::Table>() else {
            continue;
        };
        if let Some(w) = doc
            .get("build")
            .and_then(|b| b.get("rustc-wrapper"))
            .and_then(|w| w.as_str())
        {
            return Some(w.to_owned());
        }
    }
    None
}

fn is_sccache(path: &str) -> bool {
    let name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    name == "sccache" || name == "sccache.exe"
}

/// Parse `10G`, `512M`, `1024` style sizes the way sccache does (K/M/G/T, optional trailing B).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_uppercase();
    let s = s.strip_suffix('B').unwrap_or(&s);
    let (digits, mult) = match s.chars().last()? {
        'K' => (&s[..s.len() - 1], 1u64 << 10),
        'M' => (&s[..s.len() - 1], 1u64 << 20),
        'G' => (&s[..s.len() - 1], 1u64 << 30),
        'T' => (&s[..s.len() - 1], 1u64 << 40),
        _ => (s, 1),
    };
    let n: f64 = digits.trim().parse().ok()?;
    (n > 0.0).then_some((n * mult as f64) as u64)
}

/// `(hits, misses)` summed over every language/kind in `sccache --show-stats --stats-format json`.
pub fn hits_and_misses(stats_json: &str) -> Option<(u64, u64)> {
    let v: Value = serde_json::from_str(stats_json).ok()?;
    let stats = v.get("stats").unwrap_or(&v);
    let sum = |key: &str| -> u64 {
        match stats.get(key) {
            Some(Value::Object(o)) => o
                .get("counts")
                .and_then(Value::as_object)
                .map_or(0, |c| c.values().filter_map(Value::as_u64).sum()),
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
            _ => 0,
        }
    };
    Some((sum("cache_hits"), sum("cache_misses")))
}

/// Evaluate a probe. Pure: no I/O.
pub fn evaluate(probe: &BuildBoxProbe, opts: &BuildBoxOptions) -> GateOutcome {
    let mut failures: Vec<String> = Vec::new();
    let mut facts: Vec<String> = Vec::new();

    let sccache_conf: Option<toml::Table> = probe
        .sccache_config
        .as_ref()
        .and_then(|(_, t)| t.parse::<toml::Table>().ok());
    let disk = sccache_conf
        .as_ref()
        .and_then(|c| c.get("cache"))
        .and_then(|c| c.get("disk"))
        .and_then(|d| d.as_table());

    match effective_wrapper(probe) {
        None => failures.push(
            "no rustc wrapper: neither RUSTC_WRAPPER nor build.rustc-wrapper in any cargo config is set; set build.rustc-wrapper to sccache in $CARGO_HOME/config.toml"
                .to_owned(),
        ),
        Some(w) if w.is_empty() => {
            failures.push("rustc wrapper is explicitly empty, which disables it".to_owned());
        }
        Some(w) if !is_sccache(&w) => {
            failures.push(format!("rustc wrapper is {w:?}, not sccache"));
        }
        Some(w) => {
            facts.push(format!("wrapper: {w}"));
            match probe.wrapper_runs {
                Some(true) => {}
                Some(false) => failures.push(format!("wrapper {w:?} does not run (--version failed)")),
                None => failures.push(format!("wrapper {w:?} was not executed, so it is unproven")),
            }
        }
    }

    // Local disk cache first.
    let dir = probe.env.get("SCCACHE_DIR").cloned().or_else(|| {
        disk.and_then(|d| d.get("dir"))
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    });
    match &dir {
        Some(d) if !d.is_empty() => facts.push(format!("disk cache dir: {d}")),
        _ => failures.push(
            "no local disk cache: set SCCACHE_DIR or [cache.disk] dir in the sccache config".to_owned(),
        ),
    }
    if probe.env.contains_key("SCCACHE_BUCKET") {
        facts.push("remote bucket configured in addition to the local disk cache".to_owned());
    }

    // Explicit size cap.
    let size = probe
        .env
        .get("SCCACHE_CACHE_SIZE")
        .and_then(|s| parse_size(s))
        .or_else(|| {
            disk.and_then(|d| d.get("size")).and_then(|v| match v {
                toml::Value::Integer(i) => u64::try_from(*i).ok().filter(|n| *n > 0),
                toml::Value::String(s) => parse_size(s),
                _ => None,
            })
        });
    match size {
        Some(bytes) => facts.push(format!("size cap: {} MiB", bytes >> 20)),
        None => failures.push(
            "no explicit size cap: set SCCACHE_CACHE_SIZE or [cache.disk] size (the unbounded default is not acceptable on a shared box)"
                .to_owned(),
        ),
    }

    // Hit rate (reported; enforced only with --min-hit-rate).
    match probe.stats_json.as_deref().and_then(hits_and_misses) {
        Some((h, m)) if h + m > 0 => {
            let rate = h as f64 / (h + m) as f64;
            facts.push(format!("hit rate: {:.1}% ({h} hits, {m} misses)", rate * 100.0));
            if let Some(min) = opts.min_hit_rate {
                if rate < min {
                    failures.push(format!(
                        "hit rate {:.1}% is below the required {:.1}%",
                        rate * 100.0,
                        min * 100.0
                    ));
                }
            }
        }
        Some(_) => {
            facts.push("hit rate: no cacheable compilations recorded yet".to_owned());
            if opts.min_hit_rate.is_some() {
                failures
                    .push("a minimum hit rate was required but sccache recorded no compilations".to_owned());
            }
        }
        None => {
            facts.push("hit rate: unavailable (sccache stats not read)".to_owned());
            if opts.min_hit_rate.is_some() {
                failures
                    .push("a minimum hit rate was required but sccache stats were not readable".to_owned());
            }
        }
    }

    if probe.env.get("CARGO_INCREMENTAL").map(String::as_str) != Some("0") {
        facts.push(
            "warning: CARGO_INCREMENTAL is not 0; sccache cannot cache -C incremental compilations, so profiles with incremental = true get no hits"
                .to_owned(),
        );
    }

    if failures.is_empty() {
        GateOutcome::pass_with(
            GATE,
            "sccache is the rustc wrapper with a capped local disk cache",
            facts,
        )
    } else {
        let mut details: Vec<String> = failures.iter().map(|f| format!("ERROR: {f}")).collect();
        details.extend(facts.iter().map(|f| format!("note: {f}")));
        details.push(format!("{} build-box problem(s)", failures.len()));
        GateOutcome::fail(GATE, details)
    }
}
