//! Slice B — the fleet kill switch.
//!
//! One flag in iotaDB (`fleetsec:killswitch`) that every enforcement point consults through [`gate`]:
//! the shared push/`gh` path, `box-run`, and egress. Engaging it **revokes capability, it does not kill
//! processes**: no agent session (Pi, Codex, Claude) is signalled, stopped or closed. Releasing it
//! restores the capability; nothing is destroyed, so it is reversible.
//!
//! * **Owner-triggered only.** [`engage`] and [`release`] need an [`OwnerAuthority`], which only the
//!   CLI constructs from an explicit owner confirmation. [`crate::canary`] and [`crate::anomaly`] do not
//!   import this module: nothing in this crate can fire the switch automatically.
//! * **Fail-safe.** [`gate`] returns [`Decision::Deny`] when the store cannot be read or holds a value
//!   that does not parse. Only a store that answers "never engaged" allows.
//! * **Dry-run.** [`plan_engage`] reads the current state and returns what engaging would change,
//!   without writing.
//! * **Audit.** Each transition appends to `fleetsec:killswitch:log` with the epoch, who and why.
//!
//! The owner confirmation is a guard against accidental and automated firing, **not authentication**:
//! binding it to a kleis-signed owner token is listed under "Not done" in the design doc.

use crate::store::{Store, StoreError};
use serde::{Deserialize, Serialize};

/// iotaDB string key holding the current [`State`] JSON.
pub const STATE_KEY: &str = "fleetsec:killswitch";
/// iotaDB list of every transition.
pub const LOG_KEY: &str = "fleetsec:killswitch:log";
/// The exact phrase the CLI requires in `FLEETSEC_OWNER_CONFIRM` to construct [`OwnerAuthority`].
pub const OWNER_PHRASE: &str = "engage-fleet-wide";

/// A capability the switch gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// `git push` and branch writes through the shared identity.
    GitPush,
    /// `gh` API calls through the shared token.
    GhApi,
    /// Builds and commands run on the shared build box (`box-run`).
    BoxRun,
    /// Outbound network from agent hosts (egress proxy / nftables).
    Egress,
}

impl Capability {
    /// All gated capabilities.
    pub const ALL: [Capability; 4] = [
        Capability::GitPush,
        Capability::GhApi,
        Capability::BoxRun,
        Capability::Egress,
    ];

    /// Parse the CLI spelling.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "git-push" => Self::GitPush,
            "gh-api" => Self::GhApi,
            "box-run" => Self::BoxRun,
            "egress" => Self::Egress,
            _ => return None,
        })
    }
}

/// The stored switch state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// True while capabilities are revoked.
    pub engaged: bool,
    /// Monotone transition counter.
    pub epoch: u64,
    /// Who triggered the transition.
    pub by: String,
    /// Why.
    pub reason: String,
    /// RFC 3339 time.
    pub at: String,
}

/// Failures of the kill-switch slice.
#[derive(Debug, thiserror::Error)]
pub enum KillSwitchError {
    /// iotaDB failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The stored state does not parse.
    #[error("stored kill-switch state is not valid: {0}")]
    Json(#[from] serde_json::Error),
}

/// Proof the call comes from an owner action. Only the CLI builds one, from an explicit confirmation.
#[derive(Debug)]
pub struct OwnerAuthority {
    by: String,
}

impl OwnerAuthority {
    /// Accept `confirm` only if it equals [`OWNER_PHRASE`]; `by` names the person for the log.
    pub fn from_confirmation(by: &str, confirm: &str) -> Option<Self> {
        (confirm == OWNER_PHRASE && !by.trim().is_empty()).then(|| Self { by: by.to_string() })
    }
}

/// One step of a plan: what an enforcement point does while the switch is engaged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    /// Gated capability.
    pub capability: Capability,
    /// What the enforcement point refuses.
    pub effect: &'static str,
    /// How the capability comes back (always the release of this one flag).
    pub reversal: &'static str,
}

/// What engaging would do. Produced by [`plan_engage`]; writes nothing.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    /// Current state, if the flag exists.
    pub current: Option<State>,
    /// The state engaging would write.
    pub would_write: State,
    /// Per-capability effects.
    pub steps: Vec<Step>,
    /// Always true: a plan never touches the store or any process.
    pub dry_run: bool,
    /// What this never does.
    pub never: Vec<&'static str>,
}

/// An enforcement decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Switch is not engaged.
    Allow,
    /// Switch is engaged, or its state is unknown. The string says which.
    Deny(String),
}

fn read_state(store: &dyn Store) -> Result<Option<State>, KillSwitchError> {
    match store.get(STATE_KEY)? {
        None => Ok(None),
        Some(s) => Ok(Some(serde_json::from_str(&s)?)),
    }
}

/// The state, for display.
pub fn status(store: &dyn Store) -> Result<Option<State>, KillSwitchError> {
    read_state(store)
}

/// Fail-safe gate: unreadable or unparseable state denies.
pub fn gate(store: &dyn Store, capability: Capability) -> Decision {
    match read_state(store) {
        Ok(None) => Decision::Allow,
        Ok(Some(s)) if !s.engaged => Decision::Allow,
        Ok(Some(s)) => Decision::Deny(format!(
            "kill switch engaged (epoch {}, by {}): {capability:?} revoked",
            s.epoch, s.by
        )),
        Err(e) => Decision::Deny(format!("kill switch state unknown, failing safe: {e}")),
    }
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// Dry run: read the current state and describe what engaging would do. **Writes nothing.**
#[tracing::instrument(skip(store), err)]
pub fn plan_engage(store: &dyn Store, by: &str, reason: &str) -> Result<Plan, KillSwitchError> {
    let current = read_state(store)?;
    let epoch = current.as_ref().map_or(1, |s| s.epoch + 1);
    let steps = vec![
        Step {
            capability: Capability::GitPush,
            effect: "pre-push hook / push broker answers `fleetsec gate git-push` = deny; shared-identity pushes are refused",
            reversal: "fleetsec release",
        },
        Step {
            capability: Capability::GhApi,
            effect: "gh wrapper answers `fleetsec gate gh-api` = deny; the token is NOT revoked at GitHub (that is irreversible)",
            reversal: "fleetsec release",
        },
        Step {
            capability: Capability::BoxRun,
            effect: "box-run answers `fleetsec gate box-run` = deny before syncing or running anything on 10.0.63.10",
            reversal: "fleetsec release",
        },
        Step {
            capability: Capability::Egress,
            effect: "egress proxy / nft rule set consults `fleetsec gate egress`; agent hosts lose outbound except the iotaDB and Orca control paths",
            reversal: "fleetsec release",
        },
    ];
    Ok(Plan {
        current,
        would_write: State {
            engaged: true,
            epoch,
            by: by.to_string(),
            reason: reason.to_string(),
            at: now(),
        },
        steps,
        dry_run: true,
        never: vec![
            "signal, stop, or close any agent session (Pi, Codex, Claude)",
            "kill any process",
            "revoke a token or key at its provider",
            "fire without an owner confirmation",
        ],
    })
}

fn transition(
    store: &dyn Store,
    auth: &OwnerAuthority,
    engaged: bool,
    reason: &str,
) -> Result<State, KillSwitchError> {
    let epoch = read_state(store)?.map_or(1, |s| s.epoch + 1);
    let state = State {
        engaged,
        epoch,
        by: auth.by.clone(),
        reason: reason.to_string(),
        at: now(),
    };
    let json = serde_json::to_string(&state)?;
    // Log first: a state change that cannot be audited must not happen.
    store.rpush(LOG_KEY, &json)?;
    store.set(STATE_KEY, &json)?;
    Ok(state)
}

/// Engage the switch. Owner-only; never called from this crate except by the CLI.
#[tracing::instrument(skip(store, auth), err)]
pub fn engage(store: &dyn Store, auth: &OwnerAuthority, reason: &str) -> Result<State, KillSwitchError> {
    transition(store, auth, true, reason)
}

/// Release the switch: capabilities return. Owner-only.
#[tracing::instrument(skip(store, auth), err)]
pub fn release(store: &dyn Store, auth: &OwnerAuthority, reason: &str) -> Result<State, KillSwitchError> {
    transition(store, auth, false, reason)
}

/// Every transition, oldest first.
pub fn history(store: &dyn Store) -> Result<Vec<State>, KillSwitchError> {
    store
        .lrange_all(LOG_KEY)?
        .into_iter()
        .map(|v| Ok(serde_json::from_str(&v)?))
        .collect()
}
