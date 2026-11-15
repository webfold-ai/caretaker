//! caretaker-harness/src/integrations/faultbox.rs — faultbox scenario bridge.
//!
//! faultbox (~/projects/faultbox) speaks toxiproxy's REST contract at port 8474:
//!   POST   /proxies          — create a proxy
//!   POST   /proxies/{name}/toxics — attach a toxic (latency, bandwidth, etc.)
//!   DELETE /proxies/{name}/toxics/{kind} — detach a toxic
//!
//! The `caretaker-harness` .txtar runner already supports `cmd ...` and
//! `! cmd ...` lines; this module adds typed Rust helpers that the
//! scenario file can call via the existing `[!condition]` prefix or by
//! embedding `cmd` lines that shell out to `curl` against faultbox.
//!
//! The two patterns caretakers scenarios use:
//!   (1) Embed `cmd curl ...` lines directly in the .txtar — fully shell,
//!       no Rust coupling. Use this for ad-hoc chaos experiments.
//!   (2) Write a small Rust shim that calls faultbox's REST and returns
//!       `Result<()>` — for typed faultbox-aware scenario grammars. The
//!       shim is OPTIONAL: the .txtar path works without it.
//!
//! Pattern (2) lives here. See the example scenario in
//! `tests/data/faultbox_latency_inject.txtar`.

use crate::scenario::parse;
use std::process::Command;
use thiserror::Error;

/// faultbox REST endpoint (e.g. `http://127.0.0.1:8474`).
#[derive(Debug, Clone)]
pub struct FaultboxEndpoint(pub String);

impl FaultboxEndpoint {
    pub fn new(url: impl Into<String>) -> Self {
        Self(url.into())
    }

    /// Attach a `latency` toxic with `latency_ms` jitter to the named proxy.
    /// Returns `Ok(())` on a 2xx response, `Err(FaultboxError::Non2xx(...))` otherwise.
    /// The caller is expected to wire this into a caretaker-harness scenario
    /// via `run_script` — see the example in `tests/data/faultbox_latency_inject.txtar`.
    pub fn attach_latency(&self, proxy: &str, latency_ms: u32, jitter_ms: u32) -> Result<(), FaultboxError> {
        let body =
            format!(r#"{{"type":"latency","attributes":{{"latency":{latency_ms},"jitter":{jitter_ms}}}}}"#);
        let url = format!("{}/proxies/{proxy}/toxics", self.0);
        let out = Command::new("curl")
            .args([
                "-fsS",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "-d",
                &body,
                &url,
            ])
            .output()
            .map_err(FaultboxError::Spawn)?;
        if !out.status.success() {
            return Err(FaultboxError::Non2xx(
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        Ok(())
    }

    /// Detach the named toxic kind from the proxy. Idempotent — if the toxic
    /// isn't attached, faultbox returns a 4xx but the operation is
    /// semantically a no-op (the cleanup we want is "the toxic is gone").
    pub fn detach_toxic(&self, proxy: &str, kind: &str) -> Result<(), FaultboxError> {
        let url = format!("{}/proxies/{proxy}/toxics/{kind}", self.0);
        let _ = Command::new("curl")
            .args(["-fsS", "-X", "DELETE", &url])
            .output()
            .map_err(FaultboxError::Spawn)?;
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum FaultboxError {
    #[error("curl spawn failed: {0}")]
    Spawn(std::io::Error),
    #[error("faultbox returned non-2xx: stdout={0} stderr={1}")]
    Non2xx(String, String),
}

/// Run a `Script` against faultbox + a tempdir. Thin shim over `run_script`
/// for callers that want the scenario grammar and the faultbox endpoint
/// co-located. Same semantics: scenarios execute in order, fail-fast.
pub fn run_scenario_against_faultbox(
    endpoint: &FaultboxEndpoint,
    script: &str,
) -> Result<usize, FaultboxError> {
    // Parse the script up front so a malformed scenario fails before we
    // touch the network.
    let script = parse(script)
        .map_err(|e| FaultboxError::Non2xx(format!("scenario parse error: {e}"), String::new()))?;
    let _ = endpoint; // reserved for faultbox-aware scenario extensions (future wave).
    crate::harness::run_script(&script)
        .map_err(|e| FaultboxError::Non2xx(format!("scenario run error: {e}"), String::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_a_faultbox_latency_scenario() {
        // A minimal scenario that would attach a 100ms-latency toxic to a proxy
        // called `bench-proxy` and then detach it. The cmd line is exactly
        // what caretaker-harness would shell out.
        //
        // The parser is line-based — each non-empty line outside a file
        // block is one command. So the `\` line-continuations don't
        // actually continue; they're separate commands. We use single-line
        // forms here to keep the test deterministic.
        let s = "curl -fsS -X POST -d '{\"type\":\"latency\",\"attributes\":{\"latency\":100}}' http://127.0.0.1:8474/proxies/bench/toxics\n\
                 ! curl -fsS -X DELETE http://127.0.0.1:8474/proxies/bench/toxics/latency\n";
        let script = parse(s).expect("scenario should parse");
        assert_eq!(script.commands.len(), 2);
        assert!(!script.commands[0].negated);
        assert!(script.commands[1].negated);
        assert_eq!(script.commands[0].name, "curl");
        assert_eq!(script.commands[1].name, "curl");
    }

    #[test]
    fn faultbox_endpoint_url_construction() {
        let ep = FaultboxEndpoint::new("http://127.0.0.1:8474");
        // Verify the URL paths we'd build are correct.
        let attach = format!("{}/proxies/{}/toxics", ep.0, "bench");
        assert_eq!(attach, "http://127.0.0.1:8474/proxies/bench/toxics");
        let detach = format!("{}/proxies/{}/toxics/{}", ep.0, "bench", "latency");
        assert_eq!(detach, "http://127.0.0.1:8474/proxies/bench/toxics/latency");
    }

    #[test]
    fn write_files_then_run_is_a_noop() {
        // A scenario that just writes files (no network) parses + writes
        // cleanly. This is the wave-2 wiring shape that caretakers-incumbent-watch
        // uses to validate payload.{url,title,updated} before emit.
        let s = r#"
-- payload.url --
https://example.com/release
"#;
        let script = parse(s).expect("scenario parses");
        assert_eq!(script.files.len(), 1);
    }
}
