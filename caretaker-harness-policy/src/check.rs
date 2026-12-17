//! `policy check`: the artefact against its schema, and against its own tables.
//!
//! What a check is: every referential fact the document can contradict itself on. A `rule` that names no
//! `[[rules]]` row; a section that claims to carry the data of no `[[floors]]` row; a model of a banned
//! provider marked `allowed`; a segment on the forbidden VLAN; a pattern that does not compile. The strict
//! parse ([`HarnessPolicy::parse_strict`]) is the first check; if it fails the rest cannot run and the report
//! says so.
//!
//! Every check that ran is named in [`CheckReport::checks`], so a report never reads as a pass by omission.
//! With the `regex-checks` feature compiled out, the pattern compile cannot be established and is a finding,
//! never a silent skip: a gate that cannot establish its answer is failed.

use caretaker_domain::digest::Digest;
use caretaker_domain::harness_policy::{artefact_digest, HarnessPolicy, PoolState};
use serde::Serialize;
use tracing::instrument;

/// One thing wrong with the artefact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// A stable code: `schema-invalid`, `marker-missing`, `reference-unknown`, `id-shape`, `id-duplicate`,
    /// `list-empty`, `model-banned-allowed`, `until-not-rfc3339`, `net-not-cidr`, `net-forbidden-and-allowed`,
    /// `vlan-conflict`, `pattern-does-not-compile`, `pattern-not-compiled`, `tool-in-two-classes`,
    /// `number-not-positive`, `phrase-not-lowercase`, `tag-not-bracketed`, `swap-max-not-zero`,
    /// `class-has-no-condition`, `root-not-absolute`, `root-forbidden-and-allowed`, `trigger-incomplete`.
    pub code: &'static str,
    /// Where: the TOML path of the table or key.
    pub at: String,
    pub detail: String,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] at {}: {}", self.code, self.at, self.detail)
    }
}

/// The report of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    pub path: String,
    pub policy_digest: Digest,
    pub ok: bool,
    pub findings: Vec<Finding>,
    /// The checks that ran, by name.
    pub checks: Vec<&'static str>,
}

impl CheckReport {
    fn find(&mut self, code: &'static str, at: &str, detail: impl Into<String>) {
        self.findings.push(Finding {
            code,
            at: at.to_owned(),
            detail: detail.into(),
        });
    }

    fn finish(mut self) -> Self {
        self.ok = self.findings.is_empty();
        self
    }
}

/// The top-level sections a `[[floors]]` row's `data` may name.
pub const SECTIONS: &[&str] = &[
    "rules",
    "model_pools",
    "limits",
    "placement",
    "workstation",
    "machine_admission",
    "exposure",
    "bounded_loops",
    "destructive_commands",
    "write_boundary",
    "completion_claims",
    "refusal_tags",
];

/// Check the artefact. Read-only; no repository, no signature: this is the pull-request stage.
#[instrument(skip_all, fields(path))]
pub fn check(text: &str, path: &str) -> CheckReport {
    let mut r = CheckReport {
        path: path.to_owned(),
        policy_digest: artefact_digest(text.as_bytes()),
        ok: false,
        findings: Vec::new(),
        checks: vec!["digest"],
    };
    if !HarnessPolicy::has_global_bound_marker(text) {
        r.find(
            "marker-missing",
            "max_rounds",
            "the raw text has no standalone `max_rounds = <n>` line: R-X refuses to write a file that quotes the \
             loop phrases without it",
        );
    }
    r.checks.push("rx-marker");
    let doc = match HarnessPolicy::parse_strict(text, path) {
        Ok(doc) => doc,
        Err(e) => {
            r.find("schema-invalid", "", e.to_string());
            r.checks.push("schema");
            return r.finish();
        }
    };
    r.checks.push("schema");
    floors(&doc, &mut r);
    rules(&doc, &mut r);
    model_pools(&doc, &mut r);
    limits(&doc, &mut r);
    placement(&doc, &mut r);
    workstation(&doc, &mut r);
    machine_admission(&doc, &mut r);
    exposure(&doc, &mut r);
    bounded_loops(&doc, &mut r);
    destructive(&doc, &mut r);
    write_boundary(&doc, &mut r);
    completion_claims(&doc, &mut r);
    refusal_tags(&doc, &mut r);
    r.finish()
}

// --- helpers ---

fn non_empty<T>(r: &mut CheckReport, list: &[T], at: &str) {
    if list.is_empty() {
        r.find(
            "list-empty",
            at,
            "the list is empty; a floor with an empty table matches nothing and refuses nothing",
        );
    }
}

fn ran(r: &mut CheckReport, name: &'static str) {
    r.checks.push(name);
}

fn duplicates(list: &[String]) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut dups = Vec::new();
    for item in list {
        if !seen.insert(item) {
            dups.push(item.clone());
        }
    }
    dups
}

fn unique(r: &mut CheckReport, list: &[String], what: &str, at: &str) {
    for d in duplicates(list) {
        r.find(
            "id-duplicate",
            at,
            format!("{what} `{d}` is listed more than once"),
        );
    }
}

fn shape(r: &mut CheckReport, list: &[String], what: &str, at: &str, ok: impl Fn(&str) -> bool) {
    for item in list {
        if !ok(item) {
            r.find("id-shape", at, format!("{what} `{item}` is not shaped like one"));
        }
    }
}

// --- the sections ---

/// A floor row's id: a rule id (`R-A`) or a lowercase slug (`secrets-floor`).
fn is_floor_id(s: &str) -> bool {
    (s.len() == 3 && s.starts_with("R-") && s.ends_with(|c: char| c.is_ascii_uppercase()))
        || (!s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

fn floors(doc: &HarnessPolicy, r: &mut CheckReport) {
    let ids: Vec<String> = doc.floors.iter().map(|f| f.id.clone()).collect();
    non_empty(r, &ids, "floors");
    unique(r, &ids, "floor id", "floors");
    shape(r, &ids, "floor id", "floors", is_floor_id);
    for f in &doc.floors {
        if let Some(data) = &f.data {
            if !SECTIONS.contains(&data.as_str()) {
                r.find(
                    "reference-unknown",
                    &format!("floors.\"{}\".data", f.id),
                    format!("`{data}` is not a section of the document"),
                );
            }
        }
        if f.carried_by.is_empty() {
            r.find(
                "list-empty",
                &format!("floors.\"{}\".carried_by", f.id),
                "no task carries the rest of this row",
            );
        }
        for t in &f.carried_by {
            if !(t.len() >= 2 && t.starts_with('T') && t[1..].bytes().all(|b| b.is_ascii_digit())) {
                r.find(
                    "id-shape",
                    &format!("floors.\"{}\".carried_by", f.id),
                    format!("`{t}` is not a task id (T<n>)"),
                );
            }
        }
    }
    ran(r, "floors");
}

fn rule_ids(doc: &HarnessPolicy) -> Vec<String> {
    doc.rules.iter().map(|rule| rule.id.clone()).collect()
}

fn rule_reference(r: &mut CheckReport, rules: &[String], rule: &str, at: &str) {
    if !rules.iter().any(|known| known == rule) {
        r.find(
            "reference-unknown",
            at,
            format!("`{rule}` names no [[rules]] row"),
        );
    }
}

fn floor_reference(doc: &HarnessPolicy, r: &mut CheckReport, floor: &str, at: &str) {
    if !doc.floors.iter().any(|f| f.id == floor) {
        r.find(
            "reference-unknown",
            at,
            format!("`{floor}` names no [[floors]] row"),
        );
    }
}

fn rules(doc: &HarnessPolicy, r: &mut CheckReport) {
    let ids = rule_ids(doc);
    non_empty(r, &ids, "rules");
    unique(r, &ids, "rule id", "rules");
    shape(r, &ids, "rule id", "rules", |s| {
        s.len() == 3 && s.starts_with("R-") && s.ends_with(|c: char| c.is_ascii_uppercase())
    });
    for rule in &doc.rules {
        if rule.text.trim().is_empty() {
            r.find(
                "list-empty",
                &format!("rules.\"{}\".text", rule.id),
                "the rule carries no text to deliver",
            );
        }
    }
    for (rule, at) in [
        (&doc.model_pools.rule, "model_pools.rule"),
        (&doc.limits.rule, "limits.rule"),
        (&doc.placement.rule, "placement.rule"),
        (&doc.workstation.rule, "workstation.rule"),
        (&doc.machine_admission.rule, "machine_admission.rule"),
        (&doc.bounded_loops.rule, "bounded_loops.rule"),
    ] {
        rule_reference(r, &ids, rule, at);
    }
    for (floor, at) in [
        (&doc.exposure.floor, "exposure.floor"),
        (&doc.destructive_commands.floor, "destructive_commands.floor"),
        (&doc.write_boundary.floor, "write_boundary.floor"),
        (&doc.completion_claims.floor, "completion_claims.floor"),
    ] {
        floor_reference(doc, r, floor, at);
    }
    ran(r, "rules");
}

/// telos's own shape test for a model operand (`owner_floor.rs:3153`): `<provider>/<model>`, both non-empty.
pub fn is_model_id(s: &str) -> bool {
    let mut it = s.splitn(2, '/');
    let (a, b) = (it.next().unwrap_or_default(), it.next().unwrap_or_default());
    !a.is_empty()
        && !b.is_empty()
        && a.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}

fn model_pools(doc: &HarnessPolicy, r: &mut CheckReport) {
    let p = &doc.model_pools;
    non_empty(r, &p.resolution, "model_pools.resolution");
    non_empty(r, &p.agent_runtimes, "model_pools.agent_runtimes");
    non_empty(r, &p.absolute_bans, "model_pools.absolute_bans");
    let providers: Vec<String> = p.pools.iter().map(|e| e.provider.clone()).collect();
    unique(r, &providers, "pool provider", "model_pools.pools");
    let ids: Vec<String> = p.models.iter().map(|e| e.id.clone()).collect();
    non_empty(r, &ids, "model_pools.models");
    unique(r, &ids, "model id", "model_pools.models");
    shape(r, &ids, "model id", "model_pools.models", is_model_id);
    for e in &p.pools {
        if p.absolute_bans.contains(&e.provider) && e.state != PoolState::Banned {
            r.find(
                "model-banned-allowed",
                "model_pools.pools",
                format!(
                    "`{}` is banned absolutely but its pool entry is {:?}",
                    e.provider, e.state
                ),
            );
        }
    }
    for e in &p.models {
        let provider = e.id.split('/').next().unwrap_or_default();
        if p.absolute_bans.iter().any(|b| b == provider) && e.state == PoolState::Allowed {
            r.find(
                "model-banned-allowed",
                "model_pools.models",
                format!(
                    "`{}` is a model of the absolutely banned provider `{provider}` and may not be allowed",
                    e.id
                ),
            );
        }
    }
    let entries = p
        .pools
        .iter()
        .map(|e| {
            (
                format!("model_pools.pools.\"{}\"", e.provider),
                &e.until,
                &e.lanes,
            )
        })
        .chain(
            p.models
                .iter()
                .map(|e| (format!("model_pools.models.\"{}\"", e.id), &e.until, &e.lanes)),
        );
    for (at, until, lanes) in entries {
        if let Some(until) = until {
            if chrono::DateTime::parse_from_rfc3339(until).is_err() {
                r.find(
                    "until-not-rfc3339",
                    &at,
                    format!("`{until}` is not an RFC 3339 timestamp"),
                );
            }
        }
        if *lanes == Some(0) {
            r.find("number-not-positive", &at, "`lanes` is 0");
        }
    }
    ran(r, "model_pools");
}

fn limits(doc: &HarnessPolicy, r: &mut CheckReport) {
    let l = &doc.limits;
    non_empty(r, &l.tools, "limits.tools");
    non_empty(r, &l.create_verbs, "limits.create_verbs");
    non_empty(r, &l.chain_verbs, "limits.chain_verbs");
    non_empty(r, &l.required_flags, "limits.required_flags");
    unique(r, &l.required_flags, "flag", "limits.required_flags");
    shape(r, &l.required_flags, "flag", "limits.required_flags", |s| {
        s.starts_with("--")
    });
    if l.build_cpuunits == 0 {
        r.find("number-not-positive", "limits.build_cpuunits", "cpuunits is 0");
    }
    if l.cgroup_v2_default_weight == 0 {
        r.find(
            "number-not-positive",
            "limits.cgroup_v2_default_weight",
            "the default weight is 0",
        );
    }
    ran(r, "limits");
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

fn is_ipv4_cidr(s: &str) -> bool {
    let Some((ip, prefix)) = s.split_once('/') else {
        return false;
    };
    is_ipv4(ip) && !prefix.is_empty() && prefix.parse::<u8>().is_ok_and(|n| n <= 32)
}

fn placement(doc: &HarnessPolicy, r: &mut CheckReport) {
    let p = &doc.placement;
    non_empty(r, &p.forbidden, "placement.forbidden");
    non_empty(r, &p.segments, "placement.segments");
    non_empty(r, &p.forbidden_bridges, "placement.forbidden_bridges");
    non_empty(r, &p.resolution, "placement.resolution");
    for (i, n) in p.forbidden.iter().enumerate() {
        if !is_ipv4_cidr(&n.net) {
            r.find(
                "net-not-cidr",
                &format!("placement.forbidden[{i}]"),
                format!("`{}` is not an IPv4 CIDR block", n.net),
            );
        }
        if p.segments.iter().any(|s| s.net == n.net) {
            r.find(
                "net-forbidden-and-allowed",
                &format!("placement.forbidden[{i}]"),
                format!("`{}` is both a forbidden and a segment network", n.net),
            );
        }
    }
    let names: Vec<String> = p.segments.iter().map(|s| s.name.clone()).collect();
    unique(r, &names, "segment name", "placement.segments");
    let vlans: Vec<String> = p.segments.iter().map(|s| s.vlan.to_string()).collect();
    unique(r, &vlans, "segment vlan", "placement.segments");
    for (i, s) in p.segments.iter().enumerate() {
        if !is_ipv4_cidr(&s.net) {
            r.find(
                "net-not-cidr",
                &format!("placement.segments[{i}]"),
                format!("`{}` is not an IPv4 CIDR block", s.net),
            );
        }
        if s.vlan == p.forbidden_vlan {
            r.find(
                "vlan-conflict",
                &format!("placement.segments[{i}]"),
                format!(
                    "segment `{}` sits on the forbidden VLAN {}",
                    s.name, p.forbidden_vlan
                ),
            );
        }
    }
    non_empty(r, &p.guests.prefixes, "placement.guests.prefixes");
    non_empty(r, &p.guests.names, "placement.guests.names");
    non_empty(r, &p.placement_verbs, "placement.placement_verbs");
    non_empty(r, &p.placement_tools, "placement.placement_tools");
    ran(r, "placement");
}

fn workstation(doc: &HarnessPolicy, r: &mut CheckReport) {
    let w = &doc.workstation;
    for (list, at) in [
        (&w.signals, "workstation.signals"),
        (&w.recognition_variables, "workstation.recognition_variables"),
        (&w.build_tools, "workstation.build_tools"),
        (&w.build_tool_prefixes, "workstation.build_tool_prefixes"),
        (&w.js_runners, "workstation.js_runners"),
        (&w.cluster_tools, "workstation.cluster_tools"),
        (&w.sanctioned_remote, "workstation.sanctioned_remote"),
        (
            &w.scrub_recognition_variables,
            "workstation.scrub_recognition_variables",
        ),
        (&w.agent_runtimes, "workstation.agent_runtimes"),
    ] {
        non_empty(r, list, at);
    }
    unique(r, &w.js_runners, "runner", "workstation.js_runners");
    unique(r, &w.cluster_tools, "tool", "workstation.cluster_tools");
    let both: Vec<&String> = w
        .build_tools
        .iter()
        .filter(|t| w.cluster_tools.contains(t))
        .collect();
    for t in both {
        r.find(
            "tool-in-two-classes",
            "workstation",
            format!("`{t}` is both a build tool and a cluster tool"),
        );
    }
    for t in &w.js_verbose_v {
        if !w.js_runners.contains(t) {
            r.find(
                "reference-unknown",
                "workstation.js_verbose_v",
                format!("`{t}` is not a JavaScript runner"),
            );
        }
    }
    if w.local_session_cap.default == 0 {
        r.find(
            "number-not-positive",
            "workstation.local_session_cap.default",
            "the default cap is 0 (it would refuse every session)",
        );
    }
    ran(r, "workstation");
}

fn machine_admission(doc: &HarnessPolicy, r: &mut CheckReport) {
    let m = &doc.machine_admission;
    if m.build_host.trim().is_empty() {
        r.find(
            "list-empty",
            "machine_admission.build_host",
            "no build host is named",
        );
    }
    if m.desktop_max_jobs == 0 {
        r.find(
            "number-not-positive",
            "machine_admission.desktop_max_jobs",
            "0 jobs",
        );
    }
    if m.desktop_nice == 0 {
        r.find(
            "number-not-positive",
            "machine_admission.desktop_nice",
            "nice 0 is the default priority, not a guardrail",
        );
    }
    if m.desktop_scope_min_gib == 0 {
        r.find(
            "number-not-positive",
            "machine_admission.desktop_scope_min_gib",
            "0 GiB",
        );
    }
    if m.desktop_watcher_min_gib.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) {
        r.find(
            "number-not-positive",
            "machine_admission.desktop_watcher_min_gib",
            "the watcher's stop line is not above zero",
        );
    }
    if m.desktop_swap_max != "0" {
        r.find(
            "swap-max-not-zero",
            "machine_admission.desktop_swap_max",
            format!(
                "`{}` lets an over-budget run swap instead of being killed",
                m.desktop_swap_max
            ),
        );
    }
    non_empty(r, &m.build_words, "machine_admission.build_words");
    non_empty(r, &m.run_words, "machine_admission.run_words");
    non_empty(
        r,
        &m.desktop_watcher_names,
        "machine_admission.desktop_watcher_names",
    );
    ran(r, "machine_admission");
}

/// Compile `pattern` under `flags` (the JavaScript flag letters) with the lookaround-capable engine.
#[cfg(feature = "regex-checks")]
fn compile(flags: &str, pattern: &str) -> Result<(), String> {
    let mut letters = String::new();
    for c in flags.chars() {
        match c {
            'i' | 'm' | 's' | 'x' | 'u' => letters.push(c),
            other => return Err(format!("flag `{other}` is not a flag this checker knows")),
        }
    }
    let source = if letters.is_empty() {
        pattern.to_owned()
    } else {
        format!("(?{letters}){pattern}")
    };
    match fancy_regex::Regex::new(&source) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("does not compile: {e}")),
    }
}

#[cfg(not(feature = "regex-checks"))]
fn compile(_flags: &str, _pattern: &str) -> Result<(), String> {
    Err("the regex-checks feature is compiled out: the compile cannot be established".to_owned())
}

fn pattern_checks(r: &mut CheckReport, patterns: &[(&str, &str, String)]) {
    for (flags, pattern, at) in patterns {
        match compile(flags, pattern) {
            Ok(()) => {}
            Err(e) => {
                let code = if e.starts_with("the regex-checks feature") {
                    "pattern-not-compiled"
                } else {
                    "pattern-does-not-compile"
                };
                r.find(code, at, format!("`{pattern}` {e}"));
            }
        }
    }
    ran(r, "pattern-compile");
}

/// A pattern with its flags and the TOML path it sits at.
type PatternRef<'a> = (&'a str, &'a str, String);

fn exposure(doc: &HarnessPolicy, r: &mut CheckReport) {
    let e = &doc.exposure;
    non_empty(r, &e.classes, "exposure.classes");
    non_empty(r, &e.strict_paths, "exposure.strict_paths");
    non_empty(r, &e.documentation_nets, "exposure.documentation_nets");
    for (i, n) in e.documentation_nets.iter().enumerate() {
        if !is_ipv4_cidr(n) {
            r.find(
                "net-not-cidr",
                &format!("exposure.documentation_nets[{i}]"),
                format!("`{n}` is not an IPv4 CIDR block"),
            );
        }
    }
    let ids: Vec<String> = e.classes.iter().map(|c| c.id.clone()).collect();
    unique(r, &ids, "class id", "exposure.classes");
    let mut patterns: Vec<PatternRef<'_>> = Vec::new();
    for c in &e.classes {
        if c.patterns.is_empty() {
            r.find(
                "list-empty",
                &format!("exposure.classes.\"{}\"", c.id),
                "a class with no pattern matches nothing",
            );
        }
        for (i, p) in c.patterns.iter().enumerate() {
            patterns.push((
                "",
                p.as_str(),
                format!("exposure.classes.\"{}\".patterns[{i}]", c.id),
            ));
        }
    }
    pattern_checks(r, &patterns);
    ran(r, "exposure");
}

fn bounded_loops(doc: &HarnessPolicy, r: &mut CheckReport) {
    let b = &doc.bounded_loops;
    non_empty(r, &b.phrases, "bounded_loops.phrases");
    non_empty(r, &b.bound_keys, "bounded_loops.bound_keys");
    non_empty(r, &b.brief_flags, "bounded_loops.brief_flags");
    unique(r, &b.phrases, "phrase", "bounded_loops.phrases");
    for p in &b.phrases {
        if p.trim().is_empty() {
            r.find(
                "list-empty",
                "bounded_loops.phrases",
                "an empty phrase is in the table",
            );
        } else if *p != p.to_ascii_lowercase() {
            r.find(
                "phrase-not-lowercase",
                "bounded_loops.phrases",
                format!("`{p}` is not lowercase; the floor matches lowercase text"),
            );
        }
    }
    ran(r, "bounded_loops");
}

fn destructive(doc: &HarnessPolicy, r: &mut CheckReport) {
    let d = &doc.destructive_commands;
    non_empty(r, &d.classes, "destructive_commands.classes");
    non_empty(r, &d.raw_patterns, "destructive_commands.raw_patterns");
    let ids: Vec<String> = d.classes.iter().map(|c| c.id.clone()).collect();
    unique(r, &ids, "class id", "destructive_commands.classes");
    for c in &d.classes {
        let has_condition = c.markers.is_some()
            || c.programs.is_some()
            || c.program_prefix.is_some()
            || (c.redirects.is_some() && c.target_prefixes.is_some());
        if !has_condition {
            r.find(
                "class-has-no-condition",
                &format!("destructive_commands.classes.\"{}\"", c.id),
                "the class names neither a marker, a program nor a redirect",
            );
        }
    }
    let ids: Vec<String> = d.raw_patterns.iter().map(|c| c.id.clone()).collect();
    unique(r, &ids, "pattern id", "destructive_commands.raw_patterns");
    let mut patterns: Vec<PatternRef<'_>> = Vec::new();
    for rps in &d.raw_patterns {
        patterns.push((
            rps.flags.as_str(),
            rps.pattern.as_str(),
            format!("destructive_commands.raw_patterns.\"{}\"", rps.id),
        ));
    }
    pattern_checks(r, &patterns);
    ran(r, "destructive_commands");
}

fn write_boundary(doc: &HarnessPolicy, r: &mut CheckReport) {
    let w = &doc.write_boundary;
    non_empty(
        r,
        &w.machine_floor_needles,
        "write_boundary.machine_floor_needles",
    );
    unique(
        r,
        &w.machine_floor_needles,
        "needle",
        "write_boundary.machine_floor_needles",
    );
    non_empty(
        r,
        &w.forbidden_roots.prefixes,
        "write_boundary.forbidden_roots.prefixes",
    );
    non_empty(r, &w.read_only.heads, "write_boundary.read_only.heads");
    non_empty(r, &w.read_only.git_verbs, "write_boundary.read_only.git_verbs");
    non_empty(r, &w.lane.forbidden_verbs, "write_boundary.lane.forbidden_verbs");
    for (root, at) in w
        .allowed_roots
        .fixed
        .iter()
        .map(|x| (x, "write_boundary.allowed_roots.fixed"))
        .chain(std::iter::once((
            &w.allowed_roots.worktree,
            "write_boundary.allowed_roots.worktree",
        )))
    {
        if !(root.starts_with('$') || root.starts_with('/')) {
            r.find(
                "root-not-absolute",
                at,
                format!("`{root}` is neither an absolute path nor a `$VARIABLE` template"),
            );
        }
    }
    for f in &w.forbidden_roots.prefixes {
        for a in &w.allowed_roots.fixed {
            if !a.contains('$') && (f.starts_with(a.as_str()) || a.starts_with(f.as_str())) {
                r.find(
                    "root-forbidden-and-allowed",
                    "write_boundary",
                    format!("`{f}` is forbidden and inside the allowed root `{a}`"),
                );
            }
        }
    }
    let patterns = [(
        "",
        w.task_binding.task_id_pattern.as_str(),
        "write_boundary.task_binding.task_id_pattern".to_owned(),
    )];
    pattern_checks(r, &patterns);
    ran(r, "write_boundary");
}

fn completion_claims(doc: &HarnessPolicy, r: &mut CheckReport) {
    let c = &doc.completion_claims;
    non_empty(r, &c.always_required, "completion_claims.always_required");
    non_empty(r, &c.dod_requirements, "completion_claims.dod_requirements");
    let mut patterns: Vec<PatternRef<'_>> = vec![
        (
            c.measured_pattern.flags.as_str(),
            c.measured_pattern.pattern.as_str(),
            "completion_claims.measured_pattern".to_owned(),
        ),
        (
            c.unchanged_state.state_pattern.flags.as_str(),
            c.unchanged_state.state_pattern.pattern.as_str(),
            "completion_claims.unchanged_state.state_pattern".to_owned(),
        ),
        (
            c.unchanged_state.requires_pattern.flags.as_str(),
            c.unchanged_state.requires_pattern.pattern.as_str(),
            "completion_claims.unchanged_state.requires_pattern".to_owned(),
        ),
    ];
    for (i, rps) in c.always_required.iter().enumerate() {
        patterns.push((
            rps.flags.as_str(),
            rps.pattern.as_str(),
            format!("completion_claims.always_required[{i}]"),
        ));
    }
    for (i, d) in c.dod_requirements.iter().enumerate() {
        patterns.push((
            d.flags.as_str(),
            d.pattern.as_str(),
            format!("completion_claims.dod_requirements[{i}]"),
        ));
        match (&d.trigger_flags, &d.trigger_pattern) {
            (Some(f), Some(p)) => patterns.push((
                f.as_str(),
                p.as_str(),
                format!("completion_claims.dod_requirements[{i}].trigger_pattern"),
            )),
            (None, None) => {}
            _ => r.find(
                "trigger-incomplete",
                &format!("completion_claims.dod_requirements[{i}]"),
                "`trigger_flags` and `trigger_pattern` go together",
            ),
        }
    }
    pattern_checks(r, &patterns);
    ran(r, "completion_claims");
}

fn refusal_tags(doc: &HarnessPolicy, r: &mut CheckReport) {
    let t = &doc.refusal_tags;
    non_empty(r, &t.floors, "refusal_tags.floors");
    for f in &t.floors {
        floor_reference(doc, r, f, "refusal_tags.floors");
    }
    for (tag, at) in [
        (&t.secrets_floor.tag, "refusal_tags.secrets_floor.tag"),
        (&t.session_io_floor.tag, "refusal_tags.session_io_floor.tag"),
        (&t.memory_floor.tag, "refusal_tags.memory_floor.tag"),
    ] {
        if !(tag.starts_with('[') && tag.ends_with(']')) {
            r.find("tag-not-bracketed", at, format!("`{tag}` is not a `[tag]`"));
        }
    }
    non_empty(r, &t.read_floor_classes, "refusal_tags.read_floor_classes");
    ran(r, "refusal_tags");
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARTEFACT: &str = include_str!("../../policy/harness-policy.toml");

    fn fired(text: &str, code: &'static str, at: &str) -> bool {
        let r = check(text, "p");
        !r.ok
            && r.findings
                .iter()
                .any(|f| f.code == code && (f.at == at || f.at.starts_with(at) || at.starts_with(&f.at)))
    }

    #[test]
    fn the_committed_artefact_passes_every_check() {
        let r = check(ARTEFACT, "policy/harness-policy.toml");
        assert!(r.ok, "{:#?}", r.findings);
        assert!(r.findings.is_empty());
        for name in [
            "digest",
            "rx-marker",
            "schema",
            "floors",
            "rules",
            "model_pools",
            "limits",
            "placement",
            "workstation",
            "machine_admission",
            "exposure",
            "bounded_loops",
            "destructive_commands",
            "write_boundary",
            "completion_claims",
            "refusal_tags",
            "pattern-compile",
        ] {
            assert!(r.checks.contains(&name), "{name} did not run: {:?}", r.checks);
        }
        assert_eq!(r.policy_digest, artefact_digest(ARTEFACT.as_bytes()));
    }

    #[test]
    fn a_broken_schema_is_one_finding_and_stops_the_rest() {
        let r = check("max_rounds = 1\nschema = \"x\"\n", "p");
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].code, "schema-invalid");
        assert!(!r.ok);
        assert_eq!(r.checks, vec!["digest", "rx-marker", "schema"]);
    }

    #[test]
    fn a_missing_marker_is_a_finding_even_when_the_document_parses() {
        // The marker is judged on the raw text: a quoted key parses to the same field and is not the line R-X reads.
        let bad = ARTEFACT.replacen("max_rounds = 1\n", "\"max_rounds\" = 1\n", 1);
        let r = check(&bad, "p");
        assert!(
            r.findings.iter().any(|f| f.code == "marker-missing"),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn every_referential_check_goes_red_on_its_own_mutation() {
        let doc = HarnessPolicy::parse_strict(ARTEFACT, "p").unwrap();
        // The loop phrases are read from the artefact, never quoted here: R-X judges a quoted phrase.
        let phrase = &doc.bounded_loops.phrases[0];
        let quoted = format!("\"{phrase}\",");
        let upper_quoted = format!("\"{}\",", phrase.to_ascii_uppercase());
        let cases: Vec<(String, &'static str, &str)> = vec![
            (
                ARTEFACT.replacen("rule = \"R-M\"", "rule = \"R-Z\"", 1),
                "reference-unknown",
                "model_pools.rule",
            ),
            (
                ARTEFACT.replacen("floor = \"exposure-scanner\"", "floor = \"no-such-floor\"", 1),
                "reference-unknown",
                "exposure.floor",
            ),
            (
                ARTEFACT.replacen("data = \"model_pools\"", "data = \"nothing\"", 1),
                "reference-unknown",
                "floors.\"R-M\".data",
            ),
            (
                ARTEFACT.replacen(
                    "floors = [\"secrets-floor\",",
                    "floors = [\"secrets-floor\", \"nope\",",
                    1,
                ),
                "reference-unknown",
                "refusal_tags.floors",
            ),
            (
                ARTEFACT.replacen(
                    "id = \"minimax/MiniMax-M4\"\nstate = \"allowed\"",
                    "id = \"kimi/k2\"\nstate = \"allowed\"",
                    1,
                ),
                "model-banned-allowed",
                "model_pools.models",
            ),
            (
                ARTEFACT.replacen(
                    "provider = \"moonshotai\"\nstate = \"banned\"",
                    "provider = \"moonshotai\"\nstate = \"exhausted\"",
                    1,
                ),
                "model-banned-allowed",
                "model_pools.pools",
            ),
            (
                ARTEFACT.replacen("until = \"2026-12-11T13:00:00Z\"", "until = \"yesterday\"", 1),
                "until-not-rfc3339",
                "model_pools.pools.\"anthropic\"",
            ),
            (
                ARTEFACT.replacen("id = \"zai/glm-5.4\"", "id = \"zai glm-5.4\"", 1),
                "id-shape",
                "model_pools.models",
            ),
            (
                ARTEFACT.replacen("net = \"198.51.100.0/24\"", "net = \"198.51.100.0\"", 1),
                "net-not-cidr",
                "placement.segments[0]",
            ),
            (
                ARTEFACT.replacen("vlan = 362", "vlan = 58", 1),
                "vlan-conflict",
                "placement.segments[0]",
            ),
            (
                ARTEFACT.replacen("net = \"203.0.113.0/24\"", "net = \"192.0.2.0/24\"", 1),
                "net-forbidden-and-allowed",
                "placement.forbidden[0]",
            ),
            (
                ARTEFACT.replacen(
                    "\"pct\", \"qm\", \"kill\"]",
                    "\"pct\", \"qm\", \"kill\", \"cargo\"]",
                    1,
                ),
                "tool-in-two-classes",
                "workstation",
            ),
            (
                ARTEFACT.replacen("desktop_nice = 10", "desktop_nice = 0", 1),
                "number-not-positive",
                "machine_admission.desktop_nice",
            ),
            (
                ARTEFACT.replacen("desktop_swap_max = \"0\"", "desktop_swap_max = \"unlimited\"", 1),
                "swap-max-not-zero",
                "machine_admission.desktop_swap_max",
            ),
            (
                ARTEFACT.replacen(quoted.as_str(), upper_quoted.as_str(), 1),
                "phrase-not-lowercase",
                "bounded_loops.phrases",
            ),
            (
                ARTEFACT.replacen(
                    "floors = [\"secrets-floor\", \"session-io-floor\", \"dynamic-operand\"]",
                    "floors = []",
                    1,
                ),
                "list-empty",
                "refusal_tags.floors",
            ),
            (
                ARTEFACT.replacen(
                    "id = \"R-D\"\nenforcement = \"advisory\"",
                    "id = \"R-B\"\nenforcement = \"advisory\"",
                    1,
                ),
                "id-duplicate",
                "rules",
            ),
            (
                ARTEFACT.replacen("fixed = [\"$HOME/.cache/\",", "fixed = [\"cache/\",", 1),
                "root-not-absolute",
                "write_boundary.allowed_roots.fixed",
            ),
            (
                ARTEFACT.replacen("tag = \"[memory-floor]\"", "tag = \"memory-floor\"", 1),
                "tag-not-bracketed",
                "refusal_tags.memory_floor.tag",
            ),
        ];
        for (text, code, at) in cases {
            assert!(
                fired(&text, code, at),
                "{code} at {at} did not fire: {:?}",
                check(&text, "p").findings
            );
        }
        // A real duplicate phrase and a real duplicate floor row.
        let one = format!("\n  {quoted}");
        let two = format!("\n  {quoted}\n  {quoted}");
        assert!(fired(
            &ARTEFACT.replacen(one.as_str(), two.as_str(), 1),
            "id-duplicate",
            "bounded_loops.phrases"
        ));
        let row = "[[floors]]\nid = \"R-B\"\nverdict = \"keep\"\ndata = \"rules\"\ncarried_by = [\"T3\"]\n";
        let twice = format!("{row}{row}");
        assert!(fired(
            &ARTEFACT.replacen(row, twice.as_str(), 1),
            "id-duplicate",
            "floors"
        ));
    }

    #[test]
    fn a_pattern_that_does_not_compile_is_named_and_counted() {
        let bad = ARTEFACT.replacen(
            "'--hostname[= ]([A-Za-z0-9_-]+)'",
            "'--hostname[= ]([A-Za-z0-9_-]+'",
            1,
        );
        let r = check(&bad, "p");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "pattern-does-not-compile" && f.at.contains("hostname")),
            "{:?}",
            r.findings
        );
        let bad = ARTEFACT.replacen("pattern = '(baseline)'", "pattern = '(baselin'", 1);
        assert!(fired(
            &bad,
            "pattern-does-not-compile",
            "completion_claims.dod_requirements"
        ));
        // The lookaround classes compile under the engine the check uses, and an unknown flag does not.
        assert!(compile("", "(?<![\\d.])((\\d{1,3})\\.(\\d{1,3}))(?![\\d.])").is_ok());
        assert!(compile("i", "\\bPDF\\b").is_ok());
        assert!(compile("q", "x").is_err());
    }
}
