//! The everystate binding behind `caretakerctl model-check`.
//!
//! everystate's library allows **one check per process**: a check frees neither what it parsed
//! nor its string table, and the next check in the same process would inherit the table's order
//! (everystate ARCHITECTURE.md, "One check per process"). The split is therefore:
//!
//! * the **child** — `caretakerctl __model-check-run <spec.tla>`, a hidden subcommand of the
//!   same binary — calls [`run_one_check_in_process`]: exactly one
//!   `everystate::cli::run_cli` invocation per process, with everystate's own exit code.
//! * the **parent** (`caretakerctl model-check`) spawns one child per machine, parses the
//!   child's last JSON output line into a [`CheckReceipt`] ([`receipt_from_child`]), and exits
//!   non-zero if any machine failed — a failing check is a non-zero exit, never a prose warning.
//!
//! The receipt is a pure function of the spec and the checker's verdict: no timestamps, so the
//! same spec checked twice yields byte-identical receipts (with the same state counts —
//! everystate's search is deterministic).

use serde::Serialize;
use sha2::Digest as _;
use std::path::Path;

/// `caretakerctl __model-check-run` — the hidden child subcommand name.
pub const CHILD_SUBCOMMAND: &str = "__model-check-run";

/// The checker's identity, with its own version.
pub fn checker_version() -> String {
    format!("everystate {}", everystate::cli::VERSION)
}

/// The child side: run exactly ONE everystate check in this process and return its exit code.
///
/// `extra` is the argv after `-json` (the spec path, an optional `-config <cfg>`). `run_cli`
/// prints its output (TLC-compatible; with `-json`, a JSON result line) through its host, i.e.
/// to this process's stdout — the parent captures it. This function never returns an error: the
/// exit code is the verdict channel, exactly as TLC's is.
pub fn run_one_check_in_process(extra: &[String]) -> i32 {
    use std::io::Write as _;
    let mut argv = vec!["-json".to_owned()];
    argv.extend_from_slice(extra);
    let code = everystate::cli::run_cli(&argv, std::rc::Rc::new(everystate::host::NativeHost), &[]);
    let _ = std::io::stdout().flush();
    code
}

/// The verdict of one check. `Passed` iff the checker exited 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Exit 0: every invariant held in every reachable state.
    Passed,
    /// Non-zero exit and the checker named the violated invariant (or reported a temporal
    /// violation): the spec is wrong or the machine it was emitted from is.
    Violated,
    /// Non-zero exit with no violation named: a setup, parse or config error — the check could
    /// not establish an answer, which fails the gate like a violation does.
    Error,
}

/// What was checked and what came of it. Byte-identical for identical runs (no timestamps).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReceipt {
    /// The machine name, or `spec` for an externally supplied spec.
    pub machine: String,
    /// The checked TLA+ module path.
    pub spec: String,
    /// `sha256:<hex>` of the checked module's bytes.
    pub spec_digest: String,
    /// `sha256:<hex>` of the checked config's bytes, when one was checked with it.
    pub cfg_digest: Option<String>,
    /// The invariants the check was asked to establish, in check order.
    pub invariants: Vec<String>,
    pub verdict: Verdict,
    /// The checker's exit code (TLC-compatible).
    pub exit_code: i32,
    /// The checker's own status string, when its JSON output carried one.
    pub checker_status: Option<String>,
    /// The invariant the checker named as violated, when it named one.
    pub violated: Option<String>,
    /// The checker's message, when it had one.
    pub message: Option<String>,
    /// States the search generated, when the checker reported them.
    pub states_generated: Option<u64>,
    /// Distinct states found, when the checker reported them.
    pub states_distinct: Option<u64>,
    /// The checker and its version.
    pub checker: String,
}

/// sha256 of a file's bytes, as `sha256:<hex>`.
pub fn file_digest(path: &Path) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes))))
}

/// Build the receipt from the child's outcome. The parent calls this after one child exited;
/// `child_stdout` is everything the child printed.
pub fn receipt_from_child(
    machine: &str,
    spec: &Path,
    spec_digest: String,
    cfg_digest: Option<String>,
    invariants: Vec<String>,
    exit_code: i32,
    child_stdout: &str,
) -> CheckReceipt {
    let json = last_json_line(child_stdout);
    let value: Option<serde_json::Value> = json.and_then(|line| serde_json::from_str(line).ok());
    let status = value
        .as_ref()
        .and_then(|v| v.get("status"))
        .and_then(|s| s.as_str())
        .map(str::to_owned);
    let name = value
        .as_ref()
        .and_then(|v| v.get("name"))
        .and_then(|n| n.as_str())
        .map(str::to_owned);
    let message = value
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(|m| m.as_str())
        .map(str::to_owned);
    let generated = value
        .as_ref()
        .and_then(|v| v.get("generated"))
        .and_then(serde_json::Value::as_u64);
    let distinct = value
        .as_ref()
        .and_then(|v| v.get("distinct"))
        .and_then(serde_json::Value::as_u64);
    let verdict = if exit_code == 0 {
        Verdict::Passed
    } else if name.is_some() || status.as_deref() == Some("liveness") {
        Verdict::Violated
    } else {
        Verdict::Error
    };
    CheckReceipt {
        machine: machine.to_owned(),
        spec: spec.display().to_string(),
        spec_digest,
        cfg_digest,
        invariants,
        verdict,
        exit_code,
        checker_status: status,
        violated: name,
        message,
        states_generated: generated,
        states_distinct: distinct,
        checker: checker_version(),
    }
}

/// The last line of the child's output that starts with `{` — everystate's `-json` result line
/// may be preceded by other TLC output.
fn last_json_line(stdout: &str) -> Option<&str> {
    stdout
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS_JSON: &str = "Some TLC preamble\n{\"status\":\"success\",\"generated\":42,\"distinct\":41,\"queue\":0,\"depth\":4}\n";
    const VIOLATED_JSON: &str = "Error: Invariant NoLostUpdates is violated.\n{\"status\":\"violated\",\"name\":\"NoLostUpdates\",\"message\":\"Invariant NoLostUpdates is violated.\",\"generated\":9,\"distinct\":9}\n";

    fn sample_receipt(stdout: &str, exit_code: i32) -> CheckReceipt {
        receipt_from_child(
            "verify_gate",
            Path::new("/tmp/VerifyGate.tla"),
            "sha256:abc".to_owned(),
            Some("sha256:def".to_owned()),
            vec!["TypeOK".to_owned(), "TerminalSticky".to_owned()],
            exit_code,
            stdout,
        )
    }

    #[test]
    fn exit_zero_is_a_pass_with_the_counts() {
        let receipt = sample_receipt(PASS_JSON, 0);
        assert_eq!(receipt.verdict, Verdict::Passed);
        assert_eq!(receipt.states_generated, Some(42));
        assert_eq!(receipt.states_distinct, Some(41));
        assert_eq!(receipt.invariants, vec!["TypeOK", "TerminalSticky"]);
        assert_eq!(
            receipt.checker,
            format!("everystate {}", everystate::cli::VERSION)
        );
    }

    #[test]
    fn a_named_violation_is_a_violation() {
        let receipt = sample_receipt(VIOLATED_JSON, 12);
        assert_eq!(receipt.verdict, Verdict::Violated);
        assert_eq!(receipt.violated.as_deref(), Some("NoLostUpdates"));
        assert_eq!(receipt.checker_status.as_deref(), Some("violated"));
        assert_eq!(receipt.exit_code, 12);
    }

    #[test]
    fn an_unnamed_non_zero_exit_is_an_error_never_a_pass() {
        let receipt = sample_receipt("Error: no such file\n", 150);
        assert_eq!(receipt.verdict, Verdict::Error);
        assert_eq!(receipt.violated, None);
        let silent = sample_receipt("", -1);
        assert_eq!(silent.verdict, Verdict::Error);
    }

    #[test]
    fn the_receipt_serialises_in_declared_field_order() {
        let receipt = sample_receipt(PASS_JSON, 0);
        let json = serde_json::to_string(&receipt).unwrap();
        let expected_order = [
            "\"machine\":",
            "\"spec\":",
            "\"spec_digest\":",
            "\"cfg_digest\":",
            "\"invariants\":",
            "\"verdict\":",
            "\"exit_code\":",
            "\"checker_status\":",
            "\"violated\":",
            "\"message\":",
            "\"states_generated\":",
            "\"states_distinct\":",
            "\"checker\":",
        ];
        let mut last = 0;
        for field in expected_order {
            let at = json
                .find(field)
                .unwrap_or_else(|| panic!("{field} missing from {json}"));
            assert!(at > last, "{field} out of order in {json}");
            last = at;
        }
        assert!(json.contains("\"verdict\":\"passed\""));
    }
}
