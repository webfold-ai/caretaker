//! The harness policy artefact: the owner floors of the agent harness as one reviewed, signed document.
//!
//! Operately task `t3-the-floors-as-a-signed-CXSgyBzUNtqOEHKaImCk7F` (project "Harness policy by deployment", M1).
//! The inventory the data comes from is telos's `docs/harness-policy/floors-as-data.md`; the design is
//! `docs/policy.md` here. What this module owns is the **shape**: the document, its strict parse, its content
//! digest and the receipt an apply writes. It is a persistence shape (the artefact is committed, the receipt and
//! the signed record land under `.caretaker/policy/`), so by the layering rule of `AGENTS.md` it is declared in
//! this crate, the lowest layer that can hold one. The engine that checks, signs, applies and reads it back is
//! `caretaker-harness-policy`, which depends on this crate and on `caretaker-evidence` and nothing else of the
//! workspace.
//!
//! Three properties are the module's contract:
//!
//! * **Strict.** Every table refuses unknown keys (`deny_unknown_fields`), an unknown enum variant, a duplicate
//!   key and a missing key; the schema id and version are checked; nothing is defaulted silently.
//! * **Digest-pinned.** The content digest is SHA-256 over the exact bytes of the artefact. One byte changed
//!   after signing is a different digest, which is what makes a tamper nameable.
//! * **Carrying the R-X marker.** The artefact quotes the loop phrases as data. The R-X floor exempts a file
//!   that carries a standalone `max_rounds` line and refuses one that does not, so the key is part of the schema
//!   and [`HarnessPolicy::has_global_bound_marker`] lets a checker prove the raw text still carries it.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::authorize::Principal;
use crate::digest::Digest;
use crate::error::DomainError;
use crate::identifier::{GitSha, HumanId, PolicyReceiptId};

/// The `schema` value every harness policy carries.
pub const HARNESS_POLICY_SCHEMA: &str = "caretaker/harness-policy";

/// The one schema version this build reads. A document with another version is refused, never migrated on read.
pub const HARNESS_POLICY_SCHEMA_VERSION: u32 = 1;

/// Where the artefact lives in a repository.
pub const HARNESS_POLICY_PATH: &str = "policy/harness-policy.toml";

/// The directory under a repository's `.caretaker/` that holds the evidence stream, the receipts and the copies.
pub const POLICY_EVIDENCE_DIR: &str = ".caretaker/policy";

/// The file the signed policy records are appended to, one JSON line each (the evidence stream's local form).
pub const POLICY_EVIDENCE_FILE: &str = "evidence.jsonl";

/// Why a harness policy could not be read. A parse failure names the path and the parser's own message; the
/// message of `toml` names the key and the line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HarnessPolicyError {
    #[error("harness policy {path}: {detail}")]
    Invalid { path: String, detail: String },

    #[error("harness policy {path}: `schema` is {found:?}, not {HARNESS_POLICY_SCHEMA:?}")]
    UnknownSchema { path: String, found: String },

    #[error(
        "harness policy {path}: `schema_version` is {found}, and this build reads version {supported} only"
    )]
    UnsupportedVersion {
        path: String,
        found: u32,
        supported: u32,
    },
}

// ---------------------------------------------------------------------------
// the document
// ---------------------------------------------------------------------------

/// The owner floors as one document. Every field is required; every table refuses unknown keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessPolicy {
    /// The R-X global-bound marker (see the module doc). Its value bounds no loop; the artefact describes none.
    pub max_rounds: u32,
    pub schema: String,
    pub schema_version: u32,
    pub vocabulary: Vocabulary,
    pub source: PolicySource,
    pub floors: Vec<FloorRow>,
    pub rules: Vec<Rule>,
    pub model_pools: ModelPools,
    pub limits: MachineLimits,
    pub placement: Placement,
    pub workstation: Workstation,
    pub machine_admission: MachineAdmission,
    pub exposure: Exposure,
    pub bounded_loops: BoundedLoops,
    pub destructive_commands: DestructiveCommands,
    pub write_boundary: WriteBoundary,
    pub completion_claims: CompletionClaims,
    pub refusal_tags: RefusalTags,
}

/// Which vocabulary an instance carries. The public tree carries `documentation` (RFC 5737 and RFC 2544
/// addresses, invented bridges, VLANs, ids and names); the owner's tables are a `private` instance of the same
/// schema and never enter a public tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Vocabulary {
    Documentation,
    Private,
}

/// Where every table was measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySource {
    pub telos: String,
    pub inventory: String,
    pub architecture: String,
    pub measured: String,
}

/// The disposition of a floor row: the verdict the owner confirms on the Operately task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Keep,
    Move,
    Retire,
}

/// The secondary MOVE a KEEP row carries, when it carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Secondary {
    MoveTable,
    MoveNumbers,
    MovePolicy,
    MoveAuditRecord,
    MovePools,
    MoveHostData,
    ConditionalOnT4,
    MoveMechanism,
    AttributionFix,
}

/// One row of the inventory: the floor, its verdict, where its data sits in this document, and the task that
/// delivers the rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorRow {
    pub id: String,
    pub verdict: Disposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub also: Option<Secondary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    pub carried_by: Vec<String>,
}

/// `mechanical` (rank 0, a hook refuses) or `advisory` (rank 1, text only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    Mechanical,
    Advisory,
}

/// A rule text an agent reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub enforcement: Enforcement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub text: String,
}

// --- model pools (R-M) ---

/// What happens to a model operand that resolves to no entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unlisted {
    /// An unlisted model is refused: a floor that allows whatever is new is not a floor.
    Refused,
}

/// The state of a pool or a model entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolState {
    Allowed,
    Exhausted,
    Banned,
}

/// A per-day quota: refused until the next 00:00 UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reset {
    Daily,
}

/// The model pools (R-M): telos-harness/policy/pools.toml, compiled into the hook today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPools {
    pub rule: String,
    pub policy_version: u32,
    pub unlisted: Unlisted,
    pub resolution: Vec<String>,
    pub agent_runtimes: Vec<String>,
    pub absolute_bans: Vec<String>,
    pub pools: Vec<PoolEntry>,
    pub models: Vec<ModelEntry>,
}

/// A provider-wide entry, applied to every model of the provider that has no entry of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolEntry {
    pub provider: String,
    pub state: PoolState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset: Option<Reset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A per-model entry. `until` is an RFC 3339 timestamp carried as text so the bytes stay what telos wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEntry {
    pub id: String,
    pub state: PoolState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset: Option<Reset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// --- machine limits (R-E) ---

/// The CT/VM limits (R-E). The numbers are owner data; a threshold change is a reviewed diff, not a rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineLimits {
    pub rule: String,
    pub tools: Vec<String>,
    pub create_verbs: Vec<String>,
    pub chain_verbs: Vec<String>,
    pub chain_with_verb: String,
    pub required_flags: Vec<String>,
    pub build_cpuunits: u32,
    pub cgroup_v2_default_weight: u32,
}

// --- placement (R-P) ---

/// The placement policy (R-P): forbidden segments, the hostname rule, the guests, the deployment tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Placement {
    pub rule: String,
    pub policy: String,
    pub hostname_rule: String,
    pub segment_marker_flag: String,
    pub net_operand_prefix: String,
    pub placement_tools: Vec<String>,
    pub placement_verbs: Vec<String>,
    pub pvesh_create_kinds: Vec<String>,
    pub forbidden_vlan: u32,
    pub forbidden_bridges: Vec<String>,
    pub allow_file: String,
    pub resolution: Vec<String>,
    pub forbidden: Vec<ForbiddenNet>,
    pub segments: Vec<Segment>,
    pub guests: Guests,
    pub deployment_tree: DeploymentTree,
}

/// A network no Webfold guest is placed on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForbiddenNet {
    pub label: String,
    pub net: String,
}

/// An allowed segment: its name, its VLAN and its network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub name: String,
    pub vlan: u32,
    pub net: String,
}

/// How a guest is recognised as a Webfold guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guests {
    pub prefixes: Vec<String>,
    pub names: Vec<String>,
    pub known_non_webfold_vmids: Vec<String>,
}

/// The deployment tree whose new text may not carry a forbidden literal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentTree {
    pub path_segment: String,
    /// The classifier judges ANY path with the segment; the suffixes below are the forms the rule text
    /// documents, not a narrowing of the floor.
    pub judge: String,
    pub documented_suffixes: Vec<String>,
    pub documented_suffix_prefixes: Vec<String>,
    pub comment_prefixes: Vec<String>,
}

// --- the workstation classes (R-C) ---

/// The workstation classes (R-C): the recognition signals and every command list the classifier reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workstation {
    pub rule: String,
    /// These tables are extracts of the classifier's (owner_floor.rs), not its whole tables; the note says so.
    pub note: String,
    pub on_by_default: String,
    pub no_opt_out: bool,
    pub signals: Vec<String>,
    pub recognition_variables: Vec<String>,
    pub workstation_builders: Vec<String>,
    pub build_tools: Vec<String>,
    pub build_tool_prefixes: Vec<String>,
    pub package_managers: Vec<ToolVerbs>,
    pub clones: Vec<ToolVerbs>,
    pub js_runners: Vec<String>,
    pub js_allowed_only_arguments: Vec<String>,
    pub js_verbose_v: Vec<String>,
    pub cluster_tools: Vec<String>,
    pub self_targets_refused: Vec<String>,
    pub sanctioned_remote: Vec<String>,
    pub scrub_recognition_variables: Vec<String>,
    pub agent_runtimes: Vec<String>,
    pub local_session_cap: SessionCap,
    pub remote_build: RemoteBuild,
}

/// Tools and the verbs that make them a refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolVerbs {
    pub tools: Vec<String>,
    pub verbs: Vec<String>,
}

/// The local agent session cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCap {
    pub env: String,
    pub default: u32,
    pub lead_env: String,
    pub lead_marker: String,
    pub over_cap_allowed: Vec<String>,
}

/// `strict` refuses a local build; `advisory` prints the route and allows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteBuildMode {
    Strict,
    Advisory,
}

/// The remote-build policy record (telos-harness/policy/remote-build-policy.json, the candidate). The hook's
/// own parser requires `owner` and reads `remote_builders`, so a private instance can carry both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteBuild {
    pub policy: String,
    /// The owner the live file must name; the documentation instance names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub mode: RemoteBuildMode,
    pub advisory_selectable_only_by: String,
    pub env: String,
    pub user_path: String,
    /// Where the hook resolves the system path (the function and its lines in telos), not the literal: a
    /// public-source `/etc` constant reads as a server path to the house exposure scanner.
    pub system_path: String,
    /// A routing hint only: it never decides where ssh may go.
    #[serde(default)]
    pub remote_builders: Vec<String>,
    pub ignored_when: Vec<String>,
    pub never_written_by: Vec<String>,
}

// --- machine admission (R-H) ---

/// Machine admission (R-H): the build host, the desktop guardrails and the words that make a statement a build.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineAdmission {
    pub rule: String,
    pub build_host: String,
    pub build_command: String,
    pub box_run_read_only_subcommands: Vec<String>,
    pub desktop_hosts: Vec<String>,
    pub desktop_max_jobs: u32,
    pub desktop_nice: u32,
    pub desktop_scope_min_gib: u32,
    pub desktop_swap_max: String,
    pub desktop_watcher_min_gib: f64,
    pub desktop_watcher_names: Vec<String>,
    pub desktop_lease_flag: String,
    pub desktop_refused_flags: Vec<String>,
    pub desktop_inspection_words: Vec<String>,
    pub build_words: Vec<String>,
    pub run_words: Vec<String>,
}

// --- the exposure scanner's shape classes ---

/// The regex dialect a pattern is written in. It names the engine a checker must compile it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PatternSyntax {
    PythonRe,
    JavaScript,
}

/// A vocabulary is either a list of allowed spellings or a sentence saying where the list comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Vocab {
    List(Vec<String>),
    Text(String),
}

/// The exposure scanner's shape classes: a repository gate (T8), not a tool-call floor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exposure {
    /// The `[[floors]]` row this section carries the data of.
    pub floor: String,
    pub target: String,
    pub syntax: PatternSyntax,
    pub documentation_nets: Vec<String>,
    pub strict_paths: Vec<String>,
    pub never_prints_a_match: bool,
    pub classes: Vec<ExposureClass>,
}

/// One shape class: what it matches, what it is, and what is allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureClass {
    pub id: String,
    pub patterns: Vec<String>,
    pub what: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vocabulary: Option<Vocab>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_chars: Option<usize>,
}

// --- bounded loops (R-X) ---

/// The critic verdicts and what each means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdicts {
    pub accept: String,
    pub refine: String,
    pub discard: String,
}

/// The loop phrases (R-X): a closed list; `until` alone is ordinary prose and is never judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundedLoops {
    pub rule: String,
    pub remedy: String,
    pub brief_flags: Vec<String>,
    pub audit_event: String,
    pub bound_keys: Vec<String>,
    pub bound_phrases: Vec<String>,
    pub unbounded_qualifiers: Vec<String>,
    pub verdicts: Verdicts,
    pub refine_requires: String,
    pub phrases: Vec<String>,
}

// --- the destructive-command floor, both halves ---

/// The destructive-command floor: the Rust half judges the command position, the TypeScript half the raw text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestructiveCommands {
    /// The `[[floors]]` row this section carries the data of.
    pub floor: String,
    pub judge: String,
    pub text: String,
    pub classes: Vec<DestructiveClass>,
    pub raw_patterns: Vec<RawPattern>,
}

/// A command-position class: the programs it names and the argument conditions that make it fire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestructiveClass {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub programs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any_argument_prefix: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any_argument: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_arguments: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursive_short_cluster_letters: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursive_long_flags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_targets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirects: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_prefixes: Option<Vec<String>>,
}

/// A raw regular expression over the whole command text, with the refusal it prints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPattern {
    pub id: String,
    pub flags: String,
    pub pattern: String,
    pub refusal: String,
}

// --- the write boundary ---

/// The write boundary: the machine floor, the roots, the read-only command heads, the lane and task-binding rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteBoundary {
    /// The `[[floors]]` row this section carries the data of.
    pub floor: String,
    pub machine_floor_needles: Vec<String>,
    pub allowed_roots: AllowedRoots,
    pub forbidden_roots: ForbiddenRoots,
    pub read_only: ReadOnly,
    pub lane: Lane,
    pub task_binding: TaskBinding,
}

/// The roots a write may land in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedRoots {
    pub worktree: String,
    pub fixed: Vec<String>,
}

/// The roots a write may never land in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForbiddenRoots {
    pub prefixes: Vec<String>,
    pub infixes: Vec<String>,
}

/// The commands an unbound agent may run to orient itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadOnly {
    pub heads: Vec<String>,
    pub git_verbs: Vec<String>,
    pub passthrough_heads: Vec<String>,
    pub query_only: QueryOnly,
    pub exec_flags_refused: ExecFlags,
}

/// The forms of `env` and `command` that are queries, not runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryOnly {
    pub env: String,
    pub command: String,
}

/// Flags that make a reader execute a command per match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecFlags {
    pub fd: Vec<String>,
    pub rg: Vec<String>,
}

/// Never a server or watcher through the build lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lane {
    pub tool: String,
    pub forbidden_verbs: Vec<String>,
    pub refusal: String,
}

/// Every mutation is keyed to a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskBinding {
    pub task_id_pattern: String,
    pub amend_carve: String,
}

// --- the completion-claim requirements ---

/// A pattern with the flags it is compiled under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlaggedPattern {
    pub flags: String,
    pub pattern: String,
}

/// A pattern with the evidence label it stands for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelledPattern {
    pub label: String,
    pub flags: String,
    pub pattern: String,
}

/// An evidence requirement the task's own definition of done asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DodRequirement {
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_flags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_pattern: Option<String>,
    pub label: String,
    pub flags: String,
    pub pattern: String,
}

/// The unchanged-state completion: it cites the evidence already recorded and is not made to re-measure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnchangedState {
    pub state_pattern: FlaggedPattern,
    pub requires_pattern: FlaggedPattern,
    pub missing_label: String,
}

/// What a completion claim must carry, derived from the task's own definition of done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionClaims {
    /// The `[[floors]]` row this section carries the data of.
    pub floor: String,
    pub applies_to: String,
    pub always_required: Vec<LabelledPattern>,
    pub measured_pattern: FlaggedPattern,
    pub measured_label: String,
    pub dod_requirements: Vec<DodRequirement>,
    pub unchanged_state: UnchangedState,
}

// --- the refusal tags ---

/// The tag a refusal record carries, so refusal counts are per rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagRow {
    pub tag: String,
    pub rank: u8,
    pub order: String,
}

/// The tag and the classes of each read floor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalTags {
    /// The `[[floors]]` rows whose refusal classes these are.
    pub floors: Vec<String>,
    pub secrets_floor: TagRow,
    pub session_io_floor: TagRow,
    pub memory_floor: TagRow,
    pub read_floor_classes: Vec<String>,
    pub attribution_fix: String,
}

/// The top-level keys of the document, by name, so an unknown one is refused by name before the parser's
/// own message (which lists the fields of whichever nested table it parsed last).
const TOP_LEVEL_KEYS: &[&str] = &[
    "max_rounds",
    "schema",
    "schema_version",
    "vocabulary",
    "source",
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
];

impl HarnessPolicy {
    /// Parse the artefact strictly. Unknown keys, unknown variants, duplicate keys and missing keys are refused
    /// with the parser's message; a document under another schema id or version is refused by name. An unknown
    /// top-level key is refused by name first, with the document's own keys listed.
    pub fn parse_strict(text: &str, path: &str) -> Result<Self, HarnessPolicyError> {
        let invalid = |detail: String| HarnessPolicyError::Invalid {
            path: path.to_owned(),
            detail,
        };
        let table: toml::Table = toml::from_str(text).map_err(|e| invalid(e.message().to_owned()))?;
        if let Some(unknown) = table.keys().find(|k| !TOP_LEVEL_KEYS.contains(&k.as_str())) {
            return Err(invalid(format!(
                "unknown key `{unknown}` at the document root; the document's keys are {}",
                TOP_LEVEL_KEYS.join(", ")
            )));
        }
        let doc: Self = toml::from_str(text).map_err(|e| invalid(e.message().to_owned()))?;
        if doc.schema != HARNESS_POLICY_SCHEMA {
            return Err(HarnessPolicyError::UnknownSchema {
                path: path.to_owned(),
                found: doc.schema,
            });
        }
        if doc.schema_version != HARNESS_POLICY_SCHEMA_VERSION {
            return Err(HarnessPolicyError::UnsupportedVersion {
                path: path.to_owned(),
                found: doc.schema_version,
                supported: HARNESS_POLICY_SCHEMA_VERSION,
            });
        }
        Ok(doc)
    }

    /// Does the raw text carry the standalone `max_rounds` line R-X reads as the global bound? A key that is
    /// merged into another line, commented out or renamed is not the marker, whatever the parsed value says.
    pub fn has_global_bound_marker(text: &str) -> bool {
        text.lines().any(|line| {
            let t = line.trim_start();
            t.starts_with("max_rounds") && t["max_rounds".len()..].trim_start().starts_with('=')
        })
    }

    /// The document as canonical JSON: what `caretakerctl policy load --digest` prints for a reader.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// The content digest of the exact bytes of an artefact: SHA-256, hex, the domain's `Digest` form.
pub fn artefact_digest(bytes: &[u8]) -> Digest {
    Digest::sha256_hex(&hex::encode(sha2::Sha256::digest(bytes)))
}

// ---------------------------------------------------------------------------
// the actor and the receipt
// ---------------------------------------------------------------------------

/// Who signed or applied a policy record. A service principal of the daemon, or the operator at the CLI. The
/// signature is the proof; this is the name on the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyActor {
    Service(Principal),
    Operator(HumanId),
}

impl fmt::Display for PolicyActor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyActor::Service(p) => write!(f, "service:{}", p.as_str()),
            PolicyActor::Operator(h) => write!(f, "{h}"),
        }
    }
}

impl FromStr for PolicyActor {
    type Err = DomainError;

    /// `service:<principal>` (or the bare kebab-case principal name) or `human_<handle>`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bare = s.strip_prefix("service:").unwrap_or(s);
        for p in [
            Principal::ForgeStatusWriter,
            Principal::MergeQueueController,
            Principal::PolicyEvaluator,
            Principal::SecurityResponseController,
            Principal::AgentProposer,
        ] {
            if bare == p.as_str() {
                return Ok(PolicyActor::Service(p));
            }
        }
        if s.starts_with("human_") {
            return Ok(PolicyActor::Operator(s.parse::<HumanId>()?));
        }
        Err(DomainError::InvalidId {
            kind: "PolicyActor",
            value: s.to_owned(),
        })
    }
}

/// How a stage of the change path ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Ok,
    Refused,
    Failed,
}

/// One stage of the change path, with the digest the stage produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyStep {
    pub stage: String,
    pub status: StepStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<Digest>,
    pub detail: String,
}

/// What the review proof rests on. Only one basis is a review (Operately T3, fix round 1: the proof comes
/// from the forge, never from the commit's text, which a direct push can carry too).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewBasis {
    /// A merged pull request on the forge whose head carries the artefact's bytes, approved by a login
    /// other than its author's.
    PullRequestApproval,
    /// The forge answered, and no pull request qualifies: a direct push, an unmerged or unapproved pull
    /// request, a merge whose tree is not the pull request's head.
    None,
    /// The forge could not be asked: no origin, a forge the proof cannot query, an unreachable API, a
    /// token without the scope. Fail closed: an unverifiable change is refused like an unreviewed one.
    Unverifiable,
}

/// The pull request a review proof rests on, as the forge states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullRequestBasis {
    pub number: u64,
    /// The commit the pull request's merge put on the base branch: the commit under review.
    pub merge_commit: GitSha,
    pub author: String,
    /// The blob the pull request's head holds for the artefact, which must be the reviewed commit's blob.
    pub head_blob: String,
    /// The login that approved the pull request, someone other than the author.
    pub reviewer: String,
    pub review_id: u64,
}

/// The review proof for the artefact: the commit the forge was asked about, and its answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewProof {
    /// The commit that last touched the artefact on the base branch; `None` when no commit does.
    pub commit: Option<GitSha>,
    pub parents: usize,
    pub subject: String,
    pub basis: ReviewBasis,
    /// Why the basis is what it is: the sentence a person reads on the refusal or the receipt.
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<PullRequestBasis>,
}

impl ReviewProof {
    pub fn reviewed(&self) -> bool {
        self.basis == ReviewBasis::PullRequestApproval
    }
}

/// How a policy command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOutcome {
    /// `policy sign` signed the record into the evidence stream.
    Signed,
    /// `policy apply` installed the signed artefact and recorded it.
    Applied,
    /// The command refused, and recorded the refusal.
    Refused,
}

/// The receipt a policy command writes under `.caretaker/policy/receipts/`: who, what, when, the digests, the
/// signed record, and a step per stage. A refusal is a receipt too.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyReceipt {
    pub schema_version: u32,
    pub receipt_id: PolicyReceiptId,
    pub outcome: ReceiptOutcome,
    /// A stable reason code: `ok`, `unreviewed-change`, `uncommitted-change`, `schema-invalid`,
    /// `check-failed`, `unsigned-record`, `unknown-signing-key`, `bad-signature`, `tampered-artefact`.
    pub reason: String,
    /// The command that wrote it: `sign` or `apply`.
    pub command: String,
    pub repository: String,
    pub policy_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ReviewProof>,
    pub actor: PolicyActor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_id: Option<String>,
    /// The signed evidence line, exactly as it was appended to the stream (the bytes `record_digest` is
    /// taken over). Parsed with `caretaker_evidence::SignedEvidence` to verify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// SHA-256 of the record line's bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_policy_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_record_digest: Option<Digest>,
    pub recorded_at: DateTime<Utc>,
    pub steps: Vec<PolicyStep>,
}

impl PolicyReceipt {
    pub fn refused(&self) -> bool {
        self.outcome == ReceiptOutcome::Refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARTEFACT: &str = include_str!("../../policy/harness-policy.toml");

    #[test]
    fn the_committed_artefact_parses_strictly_and_carries_the_marker() {
        let doc =
            HarnessPolicy::parse_strict(ARTEFACT, HARNESS_POLICY_PATH).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(doc.schema_version, HARNESS_POLICY_SCHEMA_VERSION);
        assert_eq!(doc.max_rounds, 1);
        assert!(HarnessPolicy::has_global_bound_marker(ARTEFACT));
        assert_eq!(doc.floors.len(), 29, "one row per row of the inventory");
        assert_eq!(doc.rules.len(), 16, "the fifteen RULES rows plus R-W");
        assert_eq!(doc.bounded_loops.phrases.len(), 24);
        assert_eq!(doc.exposure.classes.len(), 9);
        assert_eq!(
            doc.machine_admission.desktop_hosts.len(),
            0,
            "owner data, never in a public tree"
        );
        let json = doc.to_json().unwrap();
        assert!(json.contains("\"schema_version\": 1"));
    }

    #[test]
    fn an_unknown_key_is_refused_by_name() {
        let bad = ARTEFACT.replacen("schema_version = 1", "schema_version = 1\nsurprise = true", 1);
        let err = HarnessPolicy::parse_strict(&bad, "p").unwrap_err().to_string();
        assert!(
            err.contains("surprise") && (err.contains("unknown key") || err.contains("unknown field")),
            "{err}"
        );
        // The top-level message names the document's keys, not a nested table's (the review's N12).
        assert!(
            err.contains("max_rounds") && !err.contains("secrets_floor"),
            "{err}"
        );
    }

    #[test]
    fn an_unknown_key_in_a_nested_table_is_refused() {
        let bad = ARTEFACT.replacen("rule = \"R-E\"", "rule = \"R-E\"\nextra = 1", 1);
        let err = HarnessPolicy::parse_strict(&bad, "p").unwrap_err().to_string();
        assert!(err.contains("extra"), "{err}");
    }

    #[test]
    fn an_unknown_variant_and_a_missing_key_are_refused() {
        let bad = ARTEFACT.replacen("vocabulary = \"documentation\"", "vocabulary = \"other\"", 1);
        assert!(HarnessPolicy::parse_strict(&bad, "p").is_err());
        let bad = ARTEFACT.replacen("schema_version = 1\n", "", 1);
        let err = HarnessPolicy::parse_strict(&bad, "p").unwrap_err().to_string();
        assert!(err.contains("schema_version"), "{err}");
    }

    #[test]
    fn a_duplicate_key_is_refused() {
        let bad = ARTEFACT.replacen("schema_version = 1", "schema_version = 1\nschema_version = 1", 1);
        assert!(HarnessPolicy::parse_strict(&bad, "p").is_err());
    }

    #[test]
    fn another_schema_or_version_is_refused_by_name() {
        let other = ARTEFACT.replacen("caretaker/harness-policy", "someone/else", 1);
        assert!(matches!(
            HarnessPolicy::parse_strict(&other, "p"),
            Err(HarnessPolicyError::UnknownSchema { .. })
        ));
        let newer = ARTEFACT.replacen("schema_version = 1", "schema_version = 2", 1);
        assert!(matches!(
            HarnessPolicy::parse_strict(&newer, "p"),
            Err(HarnessPolicyError::UnsupportedVersion { found: 2, .. })
        ));
    }

    #[test]
    fn one_byte_changes_the_digest_and_the_marker_is_judged_on_the_raw_text() {
        let a = artefact_digest(ARTEFACT.as_bytes());
        let (head, tail) = ARTEFACT.split_at(ARTEFACT.len() / 2);
        let mut middle = tail.to_owned();
        let at = middle.find('\n').unwrap();
        middle.replace_range(at..=at, " ");
        let b = artefact_digest(format!("{head}{middle}").as_bytes());
        assert_ne!(a, b);
        assert_eq!(a.hex().map(str::len), Some(64));
        // A commented-out or renamed key is not the marker, whatever else the file says.
        assert!(!HarnessPolicy::has_global_bound_marker(
            "# max_rounds = 1\nschema = \"x\"\n"
        ));
        assert!(!HarnessPolicy::has_global_bound_marker("max_roundsx = 1\n"));
        assert!(HarnessPolicy::has_global_bound_marker("  max_rounds=2\n"));
    }

    #[test]
    fn an_actor_round_trips_and_a_bogus_one_is_refused() {
        let a = "service:policy-evaluator".parse::<PolicyActor>().unwrap();
        assert_eq!(a.to_string(), "service:policy-evaluator");
        assert_eq!(
            serde_json::to_value(&a).unwrap(),
            serde_json::json!({"Service": "policy-evaluator"})
        );
        let h = "human_alice@example.org".parse::<PolicyActor>().unwrap();
        assert_eq!(h.to_string(), "human_alice@example.org");
        for bad in ["service:nobody", "human_bad handle", "", "policy-eval"] {
            assert!(bad.parse::<PolicyActor>().is_err(), "{bad}");
        }
        "merge-queue-controller".parse::<PolicyActor>().unwrap();
    }

    #[test]
    fn a_receipt_round_trips_with_its_steps() {
        let r = PolicyReceipt {
            schema_version: 1,
            receipt_id: PolicyReceiptId::generate(),
            outcome: ReceiptOutcome::Refused,
            reason: "unreviewed-change".to_owned(),
            command: "apply".to_owned(),
            repository: "-".to_owned(),
            policy_path: HARNESS_POLICY_PATH.to_owned(),
            policy_digest: Some(artefact_digest(ARTEFACT.as_bytes())),
            diff_digest: None,
            review: Some(ReviewProof {
                commit: Some("0123abcd".parse().unwrap()),
                parents: 1,
                subject: "edit by hand".to_owned(),
                basis: ReviewBasis::None,
                detail: "the forge lists no merged pull request whose merge commit is 0123abcd".to_owned(),
                pull_request: None,
            }),
            actor: "service:policy-evaluator".parse().unwrap(),
            signing_key_id: Some("ml-dsa-87:abc".to_owned()),
            record: None,
            record_digest: None,
            previous_policy_digest: None,
            previous_record_digest: None,
            recorded_at: Utc::now(),
            steps: vec![PolicyStep {
                stage: "review".to_owned(),
                status: StepStatus::Refused,
                digest: None,
                detail: "a direct push names no pull request".to_owned(),
            }],
        };
        assert!(r.refused());
        let text = serde_json::to_string(&r).unwrap();
        let back: PolicyReceipt = serde_json::from_str(&text).unwrap();
        assert_eq!(back, r);
        assert!(text.contains("unreviewed-change"));
        assert!(serde_json::from_str::<PolicyReceipt>(&format!("{{\"extra\":1,{}}}", &text[1..])).is_err());
    }
}
