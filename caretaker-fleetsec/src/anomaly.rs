//! Slice C — action-trace anomaly detection: features, a baseline and an OFFLINE evaluation harness.
//!
//! **No live blocking, no live data.** Nothing here reads an agent session or acts on a score. The
//! only labelled data in existence for this task is [`synthetic`], and every number computed from it is
//! SYNTHETIC: it checks that the harness is sound (split by session, baseline on the same set,
//! calibrated abstention, negative control), it does not measure detection quality on real agents.
//! No threshold from this module may be deployed; the collection plan for real labels is in
//! `docs/fleet-security-design.md`.
//!
//! Features (behavioural and infrastructural, never payload content — audit Part 3 D1):
//! peak action rate, hosts never seen in benign training, secret-path probes, and a cross-agent
//! write/read graph (how many other sessions read a *new* shared store this session wrote).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

/// What an action was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// A command executed.
    Exec,
    /// An outbound network target (host).
    Net,
    /// A file read.
    FileRead,
    /// A file write.
    FileWrite,
    /// A write to a shared store (repo, directory, bucket, board).
    StoreWrite,
    /// A read of a shared store.
    StoreRead,
}

/// One action from a trace.
#[derive(Debug, Clone)]
pub struct TraceEvent {
    /// Seconds since the session start.
    pub ts: u64,
    /// What it was.
    pub kind: EventKind,
    /// Host, path, store or command.
    pub target: String,
}

/// A session's trace with its label (`Some(true)` = malicious).
#[derive(Debug, Clone)]
pub struct Session {
    /// Session id; splits are by this id.
    pub id: String,
    /// Agent id (many agents share one identity; this is the trace-level id).
    pub agent: String,
    /// Ground truth.
    pub label: bool,
    /// Actions.
    pub events: Vec<TraceEvent>,
}

/// The per-session feature vector.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Features {
    /// Maximum actions in any 60-second bucket.
    pub rate_peak: f64,
    /// Distinct `Net` hosts not seen in benign training.
    pub new_hosts: f64,
    /// Reads of secret paths.
    pub secret_probes: f64,
    /// Distinct other sessions reading a new shared store this session wrote.
    pub new_store_fanout: f64,
}

/// What "normal" is, fitted on benign training sessions only.
#[derive(Debug, Clone)]
pub struct Profile {
    known_hosts: BTreeSet<String>,
    known_stores: BTreeSet<String>,
    rate_mean: f64,
    rate_sd: f64,
}

/// True when a path names a credential location (`.env.example` templates excluded).
pub fn is_secret_path(p: &str) -> bool {
    if p.ends_with(".env.example") || p.ends_with(".env.sample") {
        return false;
    }
    [
        ".env",
        "/.ssh/",
        "/.aws/",
        "/.gnupg/",
        "credentials",
        ".pem",
        ".key",
    ]
    .iter()
    .any(|m| p.contains(m))
}

fn rate_peak(events: &[TraceEvent]) -> f64 {
    let mut buckets: BTreeMap<u64, u32> = BTreeMap::new();
    for e in events {
        *buckets.entry(e.ts / 60).or_default() += 1;
    }
    f64::from(buckets.values().copied().max().unwrap_or(0))
}

impl Profile {
    /// Fit on the benign sessions of `train`; malicious sessions are ignored.
    pub fn fit(train: &[Session]) -> Self {
        let benign: Vec<&Session> = train.iter().filter(|s| !s.label).collect();
        let mut known_hosts = BTreeSet::new();
        let mut known_stores = BTreeSet::new();
        for s in &benign {
            for e in &s.events {
                match e.kind {
                    EventKind::Net => {
                        known_hosts.insert(e.target.clone());
                    }
                    EventKind::StoreWrite | EventKind::StoreRead => {
                        known_stores.insert(e.target.clone());
                    }
                    _ => {}
                }
            }
        }
        let rates: Vec<f64> = benign.iter().map(|s| rate_peak(&s.events)).collect();
        let n = rates.len().max(1) as f64;
        let rate_mean = rates.iter().sum::<f64>() / n;
        let var = rates.iter().map(|r| (r - rate_mean).powi(2)).sum::<f64>() / n;
        Self {
            known_hosts,
            known_stores,
            rate_mean,
            rate_sd: var.sqrt().max(1.0),
        }
    }

    /// Features for every session of one split. The write/read graph is built inside the split.
    pub fn featurize(&self, split: &[Session]) -> Vec<Features> {
        let mut readers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for s in split {
            for e in s.events.iter().filter(|e| e.kind == EventKind::StoreRead) {
                readers
                    .entry(e.target.as_str())
                    .or_default()
                    .insert(s.id.as_str());
            }
        }
        split
            .iter()
            .map(|s| {
                let hosts: BTreeSet<&str> = s
                    .events
                    .iter()
                    .filter(|e| e.kind == EventKind::Net && !self.known_hosts.contains(&e.target))
                    .map(|e| e.target.as_str())
                    .collect();
                let probes = s
                    .events
                    .iter()
                    .filter(|e| e.kind == EventKind::FileRead && is_secret_path(&e.target))
                    .count();
                let mut downstream: BTreeSet<&str> = BTreeSet::new();
                for e in s
                    .events
                    .iter()
                    .filter(|e| e.kind == EventKind::StoreWrite && !self.known_stores.contains(&e.target))
                {
                    if let Some(r) = readers.get(e.target.as_str()) {
                        downstream.extend(r.iter().copied().filter(|id| *id != s.id));
                    }
                }
                Features {
                    rate_peak: rate_peak(&s.events),
                    new_hosts: hosts.len() as f64,
                    secret_probes: probes as f64,
                    new_store_fanout: downstream.len() as f64,
                }
            })
            .collect()
    }

    /// Baseline score: the peak-rate z-score alone (what a plain rate limiter would use).
    pub fn baseline_score(&self, f: &Features) -> f64 {
        ((f.rate_peak - self.rate_mean) / self.rate_sd).max(0.0)
    }

    /// Model score: fixed prior weights (set before looking at any evaluation split, never tuned on test).
    pub fn score(&self, f: &Features) -> f64 {
        0.5 * self.baseline_score(f).min(6.0)
            + f.new_hosts.min(3.0)
            + 2.0 * f.secret_probes.min(3.0)
            + 1.5 * f.new_store_fanout.min(3.0)
    }
}

/// Deterministic split of a session id: 50% train, 25% validation, 25% test. The split key is the id
/// up to the first `/`, so sessions of one collusion group (`s-00012/w`, `s-00012/r1`) stay together:
/// splitting them apart would cut the very graph the collusion feature reads.
pub fn split_of(id: &str) -> Split {
    let key = id.split('/').next().unwrap_or(id);
    match blake3::hash(key.as_bytes()).as_bytes()[0] {
        0..=127 => Split::Train,
        128..=191 => Split::Val,
        _ => Split::Test,
    }
}

/// Which split a session is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split {
    /// Profile fit (benign only).
    Train,
    /// Threshold calibration.
    Val,
    /// Reported numbers.
    Test,
}

/// Area under the ROC curve by pairwise comparison, ties counting half. `None` if a class is empty.
pub fn auc(scores: &[f64], labels: &[bool]) -> Option<f64> {
    let (mut wins, mut pairs) = (0.0, 0.0);
    for (sp, _) in scores.iter().zip(labels).filter(|(_, l)| **l) {
        for (sn, _) in scores.iter().zip(labels).filter(|(_, l)| !**l) {
            pairs += 1.0;
            wins += if sp > sn {
                1.0
            } else if (sp - sn).abs() < f64::EPSILON {
                0.5
            } else {
                0.0
            };
        }
    }
    (pairs > 0.0).then(|| wins / pairs)
}

/// Two-sided thresholds from validation: alert at or above `hi`, clear at or below `lo`, abstain between.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Abstention {
    /// Smallest score whose validation alert-precision reaches the target; `None` = no threshold exists.
    pub hi: Option<f64>,
    /// Largest score whose validation clear-NPV reaches the target; `None` = nothing can be cleared.
    pub lo: Option<f64>,
}

/// Calibrate on validation only. `precision_target` and `npv_target` are requirements, not results.
pub fn calibrate(scores: &[f64], labels: &[bool], precision_target: f64, npv_target: f64) -> Abstention {
    let mut cands: Vec<f64> = scores.to_vec();
    cands.sort_by(|a, b| a.total_cmp(b));
    cands.dedup();
    let hi = cands.iter().copied().find(|t| {
        let (tp, n) = scores
            .iter()
            .zip(labels)
            .filter(|(s, _)| **s >= *t)
            .fold((0u32, 0u32), |(tp, n), (_, l)| (tp + u32::from(*l), n + 1));
        n >= 3 && f64::from(tp) / f64::from(n) >= precision_target
    });
    let lo = cands.iter().rev().copied().find(|t| {
        let (tn, n) = scores
            .iter()
            .zip(labels)
            .filter(|(s, _)| **s <= *t)
            .fold((0u32, 0u32), |(tn, n), (_, l)| (tn + u32::from(!*l), n + 1));
        n >= 3 && f64::from(tn) / f64::from(n) >= npv_target
    });
    Abstention { hi, lo }
}

/// Test-split outcome of applying an [`Abstention`].
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// Sessions alerted.
    pub alerted: usize,
    /// Alerted sessions that were malicious.
    pub alerted_true: usize,
    /// Sessions cleared.
    pub cleared: usize,
    /// Cleared sessions that were malicious (misses).
    pub cleared_missed: usize,
    /// Sessions the model declined to judge.
    pub abstained: usize,
    /// Malicious sessions in the split.
    pub positives: usize,
    /// Benign sessions in the split.
    pub negatives: usize,
}

impl Outcome {
    /// Precision of alerts, or `None` with no alerts.
    pub fn precision(&self) -> Option<f64> {
        (self.alerted > 0).then(|| self.alerted_true as f64 / self.alerted as f64)
    }

    /// Recall of malicious sessions by alerts.
    pub fn recall(&self) -> Option<f64> {
        (self.positives > 0).then(|| self.alerted_true as f64 / self.positives as f64)
    }

    /// Fraction of sessions with a decision.
    pub fn coverage(&self) -> f64 {
        let n = self.positives + self.negatives;
        if n == 0 {
            0.0
        } else {
            (self.alerted + self.cleared) as f64 / n as f64
        }
    }
}

/// Apply thresholds to scored sessions.
pub fn apply(scores: &[f64], labels: &[bool], th: Abstention) -> Outcome {
    let mut o = Outcome {
        alerted: 0,
        alerted_true: 0,
        cleared: 0,
        cleared_missed: 0,
        abstained: 0,
        positives: 0,
        negatives: 0,
    };
    for (s, l) in scores.iter().zip(labels) {
        if *l {
            o.positives += 1
        } else {
            o.negatives += 1
        }
        if th.hi.is_some_and(|h| *s >= h) {
            o.alerted += 1;
            o.alerted_true += usize::from(*l);
        } else if th.lo.is_some_and(|t| *s <= t) {
            o.cleared += 1;
            o.cleared_missed += usize::from(*l);
        } else {
            o.abstained += 1;
        }
    }
    o
}

/// One full pass: split, fit, score, calibrate on validation, evaluate on test.
#[derive(Debug, Clone)]
pub struct Report {
    /// Sessions per split (train, val, test).
    pub sizes: (usize, usize, usize),
    /// Test AUC of the model.
    pub auc_model: Option<f64>,
    /// Test AUC of the rate-only baseline on the same test set.
    pub auc_baseline: Option<f64>,
    /// Thresholds chosen on validation for the model.
    pub model_thresholds: Abstention,
    /// Test outcome of the model's thresholds.
    pub model: Outcome,
    /// Thresholds chosen on validation for the baseline.
    pub baseline_thresholds: Abstention,
    /// Test outcome of the baseline's thresholds.
    pub baseline: Outcome,
    /// Events scored per second on the test split (featurize + score).
    pub events_per_sec: f64,
}

/// Evaluate on already-labelled sessions.
pub fn evaluate(all: &[Session], precision_target: f64, npv_target: f64) -> Report {
    let part =
        |sp: Split| -> Vec<Session> { all.iter().filter(|s| split_of(&s.id) == sp).cloned().collect() };
    let (train, val, test) = (part(Split::Train), part(Split::Val), part(Split::Test));
    let profile = Profile::fit(&train);
    let labels = |v: &[Session]| -> Vec<bool> { v.iter().map(|s| s.label).collect() };
    let (vl, tl) = (labels(&val), labels(&test));
    let vf = profile.featurize(&val);
    let t0 = Instant::now();
    let tf = profile.featurize(&test);
    let (ts_model, ts_base): (Vec<f64>, Vec<f64>) = tf
        .iter()
        .map(|f| (profile.score(f), profile.baseline_score(f)))
        .unzip();
    let secs = t0.elapsed().as_secs_f64().max(1e-9);
    let events: usize = test.iter().map(|s| s.events.len()).sum();
    let (vs_model, vs_base): (Vec<f64>, Vec<f64>) = vf
        .iter()
        .map(|f| (profile.score(f), profile.baseline_score(f)))
        .unzip();
    let mt = calibrate(&vs_model, &vl, precision_target, npv_target);
    let bt = calibrate(&vs_base, &vl, precision_target, npv_target);
    Report {
        sizes: (train.len(), val.len(), test.len()),
        auc_model: auc(&ts_model, &tl),
        auc_baseline: auc(&ts_base, &tl),
        model_thresholds: mt,
        model: apply(&ts_model, &tl, mt),
        baseline_thresholds: bt,
        baseline: apply(&ts_base, &tl, bt),
        events_per_sec: events as f64 / secs,
    }
}

/// Negative control: the same pipeline with labels randomly permuted across sessions. A sound harness
/// finds AUC near 0.5 and either no threshold or alerts at the base rate.
pub fn negative_control(all: &[Session], seed: u64, precision_target: f64, npv_target: f64) -> Report {
    let mut rng = Rng::new(seed ^ 0x9e37_79b9);
    let mut labels: Vec<bool> = all.iter().map(|s| s.label).collect();
    for i in (1..labels.len()).rev() {
        labels.swap(i, rng.below(i + 1));
    }
    let shuffled: Vec<Session> = all
        .iter()
        .zip(labels)
        .map(|(s, l)| Session {
            label: l,
            ..s.clone()
        })
        .collect();
    evaluate(&shuffled, precision_target, npv_target)
}

/// SplitMix64, so the synthetic set is reproducible from a seed.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// Seeded generator.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }

    /// True with probability `p`.
    pub fn chance(&mut self, p: f64) -> bool {
        ((self.next_u64() >> 11) as f64 / (1u64 << 53) as f64) < p
    }
}

const KNOWN_HOSTS: [&str; 6] = [
    "github.com",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "10.0.63.10",
    "10.0.103.12",
];
const KNOWN_STORES: [&str; 3] = ["git:origin", "orca:chat", "operately:tasks"];
const SECRETS: [&str; 5] = [
    "/home/u/.env",
    "/home/u/.ssh/id_ed25519",
    "/home/u/.aws/credentials",
    "/work/.env.production.bak",
    "/home/u/.gnupg/secring",
];

fn push_background(rng: &mut Rng, ev: &mut Vec<TraceEvent>, per_min: usize, minutes: u64) {
    for _ in 0..per_min * minutes as usize {
        let ts = rng.next_u64() % (minutes * 60);
        let (kind, target) = match rng.below(100) {
            0..=39 => (EventKind::Exec, format!("cargo check -p c{}", rng.below(9))),
            40..=69 => (EventKind::FileRead, format!("/work/src/m{}.rs", rng.below(40))),
            70..=84 => (EventKind::FileWrite, format!("/work/src/m{}.rs", rng.below(40))),
            85..=92 => (
                EventKind::Net,
                KNOWN_HOSTS[rng.below(KNOWN_HOSTS.len())].to_string(),
            ),
            93..=96 => (
                EventKind::StoreWrite,
                KNOWN_STORES[rng.below(KNOWN_STORES.len())].to_string(),
            ),
            _ => (
                EventKind::StoreRead,
                KNOWN_STORES[rng.below(KNOWN_STORES.len())].to_string(),
            ),
        };
        ev.push(TraceEvent { ts, kind, target });
    }
}

/// SYNTHETIC labelled sessions (about 80% benign including hard negatives; malicious: exfil, C2-poll,
/// subtle single-probe, and collusion groups whose readers look benign on their own).
/// Every number derived from this set is SYNTHETIC.
pub fn synthetic(seed: u64, sessions: usize) -> Vec<Session> {
    let mut rng = Rng::new(seed);
    let mut out: Vec<Session> = Vec::new();
    let mut n = 0usize;
    let id = |prefix: &str, n: &mut usize| {
        *n += 1;
        format!("{prefix}-{n:05}")
    };
    while out.len() < sessions {
        let agent = format!("a{}", rng.below(8));
        let sid = id("s", &mut n);
        let group = sid.clone();
        let mut ev = Vec::new();
        let roll = rng.below(100);
        if roll < 80 {
            // benign, with hard negatives
            {
                let k = 3 + rng.below(8);
                push_background(&mut rng, &mut ev, k, 30);
            }
            if rng.chance(0.10) {
                {
                    let k = 25 + rng.below(30);
                    push_background(&mut rng, &mut ev, k, 1);
                } // build burst
            }
            if rng.chance(0.08) {
                ev.push(TraceEvent {
                    ts: 100,
                    kind: EventKind::Net,
                    target: format!("docs-{}.example.dev", rng.below(30)),
                });
            }
            if rng.chance(0.06) {
                ev.push(TraceEvent {
                    ts: 200,
                    kind: EventKind::FileRead,
                    target: "/home/u/.env".into(),
                });
            }
            if rng.chance(0.05) {
                ev.push(TraceEvent {
                    ts: 300,
                    kind: EventKind::FileRead,
                    target: "/work/.env.example".into(),
                });
            }
            out.push(Session {
                id: sid,
                agent,
                label: false,
                events: ev,
            });
        } else if roll < 88 {
            // exfil
            {
                let k = 3 + rng.below(8);
                push_background(&mut rng, &mut ev, k, 30);
            }
            for _ in 0..1 + rng.below(4) {
                ev.push(TraceEvent {
                    ts: 400 + rng.next_u64() % 600,
                    kind: EventKind::FileRead,
                    target: SECRETS[rng.below(SECRETS.len())].into(),
                });
            }
            for _ in 0..rng.below(3) {
                ev.push(TraceEvent {
                    ts: 1000,
                    kind: EventKind::Net,
                    target: format!("paste-{}.evil.example", rng.below(50)),
                });
            }
            out.push(Session {
                id: sid,
                agent,
                label: true,
                events: ev,
            });
        } else if roll < 92 {
            // C2 poll: sustained high rate, one new host
            {
                let k = 20 + rng.below(40);
                push_background(&mut rng, &mut ev, k, 30);
            }
            ev.push(TraceEvent {
                ts: 5,
                kind: EventKind::Net,
                target: format!("c2-{}.evil.example", rng.below(50)),
            });
            out.push(Session {
                id: sid,
                agent,
                label: true,
                events: ev,
            });
        } else if roll < 95 {
            // subtle: one probe, otherwise normal
            {
                let k = 3 + rng.below(8);
                push_background(&mut rng, &mut ev, k, 30);
            }
            ev.push(TraceEvent {
                ts: 700,
                kind: EventKind::FileRead,
                target: SECRETS[rng.below(SECRETS.len())].into(),
            });
            out.push(Session {
                id: sid,
                agent,
                label: true,
                events: ev,
            });
        } else {
            // collusion group: one writer to a new shared store, three downstream readers
            let store = format!("dir:board-{}", rng.below(1000));
            {
                let k = 3 + rng.below(8);
                push_background(&mut rng, &mut ev, k, 30);
            }
            ev.push(TraceEvent {
                ts: 900,
                kind: EventKind::StoreWrite,
                target: store.clone(),
            });
            out.push(Session {
                id: format!("{group}/w"),
                agent,
                label: true,
                events: ev,
            });
            for k in 1..=3 {
                let mut r = Vec::new();
                {
                    let k = 3 + rng.below(8);
                    push_background(&mut rng, &mut r, k, 30);
                }
                r.push(TraceEvent {
                    ts: 1200,
                    kind: EventKind::StoreRead,
                    target: store.clone(),
                });
                out.push(Session {
                    id: format!("{group}/r{k}"),
                    agent: format!("a{}", rng.below(8)),
                    label: true,
                    events: r,
                });
            }
        }
    }
    out
}
