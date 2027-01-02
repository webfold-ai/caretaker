//! Consumers of the kill switch: the cached, per-consumer-policy check behind `fleetsec gate`, the
//! `gh` classifier behind `fleetsec gh-guard`, and the text of the generated git hook and `gh` shim.
//!
//! All policy lives here (R16); the generated shell is `exec fleetsec …` and nothing else.
//!
//! # When the check itself fails
//!
//! [`killswitch::gate`] answers "deny" for an unreadable store. A consumer needs one more input: what
//! to do when it cannot find out. [`check`] therefore keeps a **last-known-state cache** (a read cache,
//! not durable state; the switch lives in iotaDB). On a store error:
//!
//! 1. cache says *engaged* → **deny**, whatever the policy (an outage must not release a switch the
//!    owner pulled);
//! 2. otherwise the consumer's [`OnError`] decides, and a warning says the state was not checked.
//!
//! Policy per consumer (reasons in `docs/fleet-security-design.md`, "Wiring"): `git push` and `gh`
//! mutations fail **closed** (outward, public, hard to undo); `box-run` fails **open** with a loud
//! warning (an iotaDB outage must not stop every build fleet-wide, and the owner cannot engage the
//! switch during that outage anyway).

use crate::killswitch::{Capability, Decision, State};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// What a consumer does when the switch state cannot be established and no engaged state is cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnError {
    /// Proceed, with a warning.
    Allow,
    /// Refuse.
    Deny,
}

impl OnError {
    /// Parse the CLI spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Where a verdict came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Read from the store just now.
    Live,
    /// Store unreadable; the last known state was *engaged*.
    CacheEngaged,
    /// Store unreadable; the consumer's [`OnError`] decided.
    ErrorPolicy,
}

/// A consumer's verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Allow or deny.
    pub decision: Decision,
    /// Why.
    pub source: Source,
    /// Set when the state was not checked live; callers print it to stderr.
    pub warning: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Cached {
    engaged: bool,
    epoch: u64,
    seen_at: String,
}

/// Default cache directory: `$FLEETSEC_STATE_DIR`, else `$HOME/.local/state/fleetsec`.
pub fn default_state_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("FLEETSEC_STATE_DIR") {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(".local/state/fleetsec")
}

fn cache_path(dir: &Path) -> PathBuf {
    dir.join("last-state.json")
}

fn write_cache(dir: &Path, state: Option<&State>) {
    let c = Cached {
        engaged: state.is_some_and(|s| s.engaged),
        epoch: state.map_or(0, |s| s.epoch),
        seen_at: chrono::Utc::now().to_rfc3339(),
    };
    let Ok(json) = serde_json::to_string(&c) else {
        return;
    };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let tmp = dir.join(format!("last-state.json.{}", std::process::id()));
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, cache_path(dir)).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn read_cache(dir: &Path) -> Option<Cached> {
    serde_json::from_str(&std::fs::read_to_string(cache_path(dir)).ok()?).ok()
}

/// Check the switch for `capability`, keeping the cache in `state_dir` fresh.
pub fn check(store: &dyn Store, capability: Capability, state_dir: &Path, on_error: OnError) -> Verdict {
    match crate::killswitch::status(store) {
        Ok(state) => {
            write_cache(state_dir, state.as_ref());
            let decision = match &state {
                Some(s) if s.engaged => Decision::Deny(format!(
                    "fleet kill switch engaged (epoch {}, by {}, reason: {}): {capability:?} revoked",
                    s.epoch, s.by, s.reason
                )),
                _ => Decision::Allow,
            };
            Verdict {
                decision,
                source: Source::Live,
                warning: None,
            }
        }
        Err(e) => {
            if read_cache(state_dir).is_some_and(|c| c.engaged) {
                return Verdict {
                    decision: Decision::Deny(format!(
                        "kill switch state unreadable ({e}); last known state was ENGAGED"
                    )),
                    source: Source::CacheEngaged,
                    warning: None,
                };
            }
            match on_error {
                OnError::Allow => Verdict {
                    decision: Decision::Allow,
                    source: Source::ErrorPolicy,
                    warning: Some(format!(
                        "kill switch NOT checked ({e}); failing open for {capability:?}"
                    )),
                },
                OnError::Deny => Verdict {
                    decision: Decision::Deny(format!(
                        "kill switch state unknown ({e}); failing closed for {capability:?}"
                    )),
                    source: Source::ErrorPolicy,
                    warning: None,
                },
            }
        }
    }
}

/// Whether a `gh` invocation can change anything. Unknown is [`GhClass::Mutating`]: only a short
/// allowlist of read verbs passes without consulting the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GhClass {
    /// Reads only.
    ReadOnly,
    /// Writes, or not known to be a read.
    Mutating,
}

/// Classify the arguments of a `gh` command line.
pub fn classify_gh(args: &[String]) -> GhClass {
    let a: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|s| !s.starts_with('-') || *s == "--version")
        .collect();
    let flags: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|s| s.starts_with('-'))
        .collect();
    let verb = |i: usize| a.get(i).copied().unwrap_or("");
    let ro = match verb(0) {
        "--version" | "help" | "status" | "browse" | "search" => true,
        "pr" | "issue" | "run" | "release" | "repo" | "workflow" | "gist" | "label" | "ruleset" | "cache"
        | "project" => {
            matches!(
                verb(1),
                "view" | "list" | "status" | "diff" | "checks" | "watch" | "download"
            )
        }
        "auth" => matches!(verb(1), "status"),
        "api" => {
            let method = args
                .windows(2)
                .find(|w| matches!(w[0].as_str(), "-X" | "--method"))
                .map(|w| w[1].as_str())
                .or_else(|| args.iter().find_map(|s| s.strip_prefix("--method=")))
                .or_else(|| {
                    args.iter()
                        .find_map(|s| s.strip_prefix("-X"))
                        .filter(|m| !m.is_empty())
                });
            let fields = flags.iter().any(|f| {
                *f == "--input"
                    || *f == "--field"
                    || *f == "--raw-field"
                    || (!f.starts_with("--") && (f.starts_with("-f") || f.starts_with("-F")))
            });
            // `graphql` is a POST endpoint and may mutate: never read-only.
            verb(1) != "graphql" && !fields && method.is_none_or(|m| m.eq_ignore_ascii_case("GET"))
        }
        _ => false,
    };
    if ro {
        GhClass::ReadOnly
    } else {
        GhClass::Mutating
    }
}

/// The generated `pre-push` hook. It chains to the repository's own `pre-push` (a global
/// `core.hooksPath` replaces `.git/hooks`, so without chaining existing hooks would silently stop).
pub fn pre_push_hook(fleetsec_bin: &str) -> String {
    format!(
        r#"#!/bin/sh
# Installed by `fleetsec hooks install`. No policy here: `fleetsec gate` decides.
# git passes the remote name and url as $1 $2 and ref lines on stdin.
FLEETSEC="{fleetsec_bin}"
if ! command -v "$FLEETSEC" >/dev/null 2>&1; then
  echo "fleetsec pre-push: $FLEETSEC not found; refusing the push (fail closed). Owner: install fleetsec or unset core.hooksPath." >&2
  exit 1
fi
"$FLEETSEC" gate git-push --on-error deny || exit 1
umask 077
tuples=$(mktemp) || exit 1
trap 'rm -f "$tuples"' EXIT
cat >"$tuples" || exit 1
[ -s "$tuples" ] || exit 0
/usr/local/bin/fleet-commit-guard pre-push "$@" <"$tuples" || exit 1
common=$(git rev-parse --git-common-dir) || exit 1
for hook in "$common/hooks/pre-push" .githooks/pre-push; do
  if [ -x "$hook" ] && ! [ "$hook" -ef "$0" ]; then
    "$hook" "$@" <"$tuples" || exit 1
  fi
done
exit 0
"#
    )
}

/// The generated `gh` shim. Put its directory before the real `gh` on `PATH`.
pub fn gh_shim(fleetsec_bin: &str) -> String {
    format!(
        r#"#!/bin/sh
# Installed by `fleetsec hooks install`. No policy here: `fleetsec gh-guard` classifies and decides.
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
FLEETSEC="{fleetsec_bin}"
REAL="$(PATH="$(printf %s "$PATH" | tr ':' '\n' | grep -vx "$SELF_DIR" | paste -sd:)" command -v gh)"
[ -n "$REAL" ] || {{ echo "gh shim: real gh not found" >&2; exit 127; }}
if command -v "$FLEETSEC" >/dev/null 2>&1; then
  "$FLEETSEC" gh-guard -- "$@" || exit 1
else
  # Cannot classify without the binary: only the version flag passes.
  [ "$1" = "--version" ] || {{ echo "gh shim: $FLEETSEC not found; refusing (fail closed)" >&2; exit 1; }}
fi
exec "$REAL" "$@"
"#
    )
}
