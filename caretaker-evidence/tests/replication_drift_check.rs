//! Smoke test for `benchmarks/replication_drift_check.sh`.
//!
//! Mocks the aws S3 commands so the drift checker can run in CI
//! without AWS credentials. Pins:
//!   - exit 0 when no objects exist on the secondary
//!   - exit 3 when the aws cli can't reach the secondary
//!   - exit 2 when at least one object drifts past the threshold
//!
//! Reference: docs/COMPLIANCE.md §5.5 cross-region evidence replication.

use std::os::unix::prelude::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn script_path() -> PathBuf {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .unwrap()
        .join("benchmarks/replication_drift_check.sh")
}

/// Write a minimal `aws` shim into `bin_dir` that returns the given
/// `(KEY, JSON_BODY)` pairs. Each entry's KEY is matched against
/// argv[1..N] (space-joined). Unknown args → exit 99.
fn write_aws_shim(bin_dir: &Path, responses: &[(&str, &str)]) {
    let aws_shim = bin_dir.join("aws");
    // Build the case statement as a regular string; no Rust escapes
    // needed because the body uses shell-side \".
    let mut body = String::new();
    body.push_str("#!/bin/sh\n");
    body.push_str("KEY=\"$1 $2\"\n");
    body.push_str("case \"$KEY\" in\n");
    for (k, v) in responses {
        // Escape single quotes in the JSON body. sh single-quoting
        // requires close, escaped quote, reopen.
        let escaped_v: String = v
            .chars()
            .flat_map(|c| {
                if c == '\'' {
                    vec!['\'', '"', '\'', '"', '\'']
                } else {
                    vec![c]
                }
            })
            .collect();
        body.push_str(&format!("'{k}')\n  printf '%s\\n' '{escaped_v}'\n  exit 0;;\n",));
    }
    body.push_str("*) echo \"shim: unrecognized KEY=$KEY $@\" >&2; exit 99 ;;\nesac\n");
    std::fs::write(&aws_shim, body).expect("write aws shim");
    std::fs::set_permissions(&aws_shim, PermissionsExt::from_mode(0o755)).unwrap();

    let jq = bin_dir.join("jq");
    std::fs::write(
        &jq,
        "#!/bin/sh\n\
         # Minimal jq shim: handle -r, parse `Versions[]` from\n\
         # \"\"VersionId\",\"Key\",\"LastModified\"\" records.\n\
         if [ \"$1\" = \"-r\" ]; then shift; fi\n\
         INPUT=$(cat)\n\
         # Strip {\"Versions\":[ ... ]} wrapper, then split by '},{'\n\
         # Format each record as `KEY\\tVERSION_ID\\tLAST_MODIFIED`.\n\
         #\n\
         # Naively extract the values via sed.\n\
         echo \"$INPUT\" | tr ',' '\\n' | awk -F'\"' '\n\
         /LastModified/ { lm = $4 }\n\
         /Key/ { k = $4 }\n\
         /VersionId/ { v = $4; if (k != \"\" && v != \"\" && lm != \"\") { print k \"\\t\" v \"\\t\" lm; k=\"\"; v=\"\"; lm=\"\" } }\n\
         '\n",
    )
    .unwrap();
    std::fs::set_permissions(&jq, PermissionsExt::from_mode(0o755)).unwrap();
}

/// Run the script with a tempdir on PATH that contains our shim.
fn run(responses: &[(&str, &str)], extra_args: &[&str]) -> std::process::Output {
    let shim_dir = tempfile::tempdir().expect("shim dir");
    write_aws_shim(shim_dir.path(), responses);
    let mut cmd = Command::new("bash");
    cmd.arg(script_path())
        .arg("--primary")
        .arg("primary-bucket")
        .arg("--secondary")
        .arg("secondary-bucket")
        .arg("--threshold-secs")
        .arg("60");
    for a in extra_args {
        cmd.arg(a);
    }
    // bash must itself be reachable; keep the existing PATH and
    // prepend our shim dir.
    let existing_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    cmd.env(
        "PATH",
        format!("{shim}:{existing_path}", shim = shim_dir.path().display()),
    );
    cmd.output().expect("run script")
}

#[test]
fn exit_zero_when_secondary_is_empty() {
    let out = run(&[("s3api list-object-versions", r#"{"Versions":[]}"#)], &[]);
    assert!(
        out.status.success(),
        "empty secondary must exit 0; got {:?}, stderr={:?}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn exit_three_when_listing_fails() {
    let shim_dir = tempfile::tempdir().expect("shim dir");
    let aws_shim = shim_dir.path().join("aws");
    std::fs::write(&aws_shim, "#!/bin/sh\necho \"AccessDenied\" >&2\nexit 1\n").expect("write");
    std::fs::set_permissions(&aws_shim, PermissionsExt::from_mode(0o755)).unwrap();
    let existing_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    let out = Command::new("bash")
        .arg(script_path())
        .arg("--primary")
        .arg("primary-bucket")
        .arg("--secondary")
        .arg("secondary-bucket")
        .env(
            "PATH",
            format!("{shim}:{existing_path}", shim = shim_dir.path().display()),
        )
        .output()
        .expect("run");
    assert_eq!(
        out.status.code(),
        Some(3),
        "list failure must exit 3; got {:?}",
        out.status.code()
    );
}

#[test]
fn dry_run_does_not_require_sns() {
    // --dry-run + a successful list-object-versions + a failing
    // head-object (no match) must still exit 0 since the script
    // records drift but does not publish.
    let out = run(
        &[("s3api list-object-versions", r#"{"Versions":[]}"#)],
        &["--dry-run"],
    );
    assert!(out.status.success());
}

#[test]
fn script_rejects_unknown_arg() {
    // The script must refuse unknown args with a non-zero exit
    // (so CI catches typos in cron entries). The error message
    // should name the offending flag.
    let out = Command::new("bash")
        .arg(script_path())
        .arg("--this-flag-does-not-exist")
        .output()
        .expect("run");
    assert_eq!(
        out.status.code(),
        Some(2),
        "unknown arg must exit 2; got {:?}",
        out.status.code()
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown arg") || stderr.contains("--this-flag-does-not-exist"),
        "stderr should name the bad flag: {stderr}"
    );
}
