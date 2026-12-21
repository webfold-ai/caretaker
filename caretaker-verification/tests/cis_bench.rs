//! The CIS-style control-table runner: red/green on a fixture host, refusal before execution,
//! determinism, and the never-a-pass rule for a control that cannot be evaluated.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use caretaker_domain::{
    digest::Digest,
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceStatus},
    identifier::{GitSha, PatchId, RepositoryId},
};
use caretaker_verification::gates::cis::{
    builtin_controls, parse_controls, run_controls, CisHost, CisTarget,
};
use caretaker_verification::{ProfileCommand, VerificationProfile, Verifier};

fn subject() -> EvaluationSubject {
    EvaluationSubject {
        repository_id: RepositoryId::generate(),
        head_sha: GitSha::new("4fe2b0c"),
        base_sha: GitSha::new("3c5e8ca"),
        patch_id: PatchId::generate(),
        policy_digest: Digest::sha256_hex("policy"),
        profile_digest: Digest::sha256_hex("profile"),
        environment: None,
    }
}

fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc)
}

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("cis-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

/// A fixture host that satisfies the embedded Linux table, except where a test breaks it.
fn linux_host() -> tempfile::TempDir {
    let dir = fixture();
    let root = dir.path();
    write(root, "etc/crontab", "# crontab\n");
    chmod(&root.join("etc/crontab"), 0o600);
    std::fs::create_dir_all(root.join("etc/cron.d")).unwrap();
    chmod(&root.join("etc/cron.d"), 0o700);
    write(
        root,
        "etc/ssh/sshd_config",
        "LoginGraceTime 30\nMaxAuthTries 3\nPermitEmptyPasswords no\nPermitRootLogin no\n",
    );
    write(root, "proc/modules", "");
    write(root, "proc/sys/kernel/randomize_va_space", "2\n");
    write(root, "proc/sys/kernel/yama/ptrace_scope", "1\n");
    write(root, "proc/sys/fs/suid_dumpable", "0\n");
    write(root, "proc/sys/net/ipv4/ip_forward", "0\n");
    for scope in ["all", "default"] {
        write(
            root,
            &format!("proc/sys/net/ipv4/conf/{scope}/send_redirects"),
            "0\n",
        );
        write(
            root,
            &format!("proc/sys/net/ipv4/conf/{scope}/accept_redirects"),
            "0\n",
        );
    }
    write(root, "proc/mounts", "/dev/sda1 /var/lib/docker ext4 rw 0 0\n");
    write(root, "etc/docker/daemon.json", "{\"userland-proxy\": false}\n");
    chmod(&root.join("etc/docker/daemon.json"), 0o600);
    chmod(&root.join("etc/docker"), 0o755);
    write(root, "var/run/docker.sock", "");
    chmod(&root.join("var/run/docker.sock"), 0o660);
    write(root, "run/containerd/containerd.sock", "");
    chmod(&root.join("run/containerd/containerd.sock"), 0o660);
    dir
}

fn host(root: &Path) -> CisHost {
    CisHost::new(root, root.join("var/run/docker.sock"))
}

async fn run_linux(root: &Path) -> Vec<Evidence> {
    let controls = builtin_controls(CisTarget::Linux).unwrap();
    run_controls(&subject(), &controls, CisTarget::Linux, &host(root), now())
        .await
        .unwrap()
}

/// control id -> (status, summary), the comparable shape of a run.
fn rows(evidence: &[Evidence]) -> BTreeMap<String, (EvidenceStatus, String)> {
    evidence
        .iter()
        .map(|e| {
            (
                e.labels.get("control").cloned().unwrap_or_default(),
                (e.status, e.summary.clone()),
            )
        })
        .collect()
}

fn row<'a>(evidence: &'a [Evidence], control: &str) -> &'a Evidence {
    evidence
        .iter()
        .find(|e| e.labels.get("control").map(String::as_str) == Some(control))
        .unwrap_or_else(|| panic!("no row for control {control}"))
}

#[tokio::test]
async fn red_then_green_isolates_the_violation() {
    let dir = linux_host();
    let root = dir.path();

    // Red: the crontab is world-writable.
    chmod(&root.join("etc/crontab"), 0o666);
    let red = run_linux(root).await;
    assert_eq!(row(&red, "2.4.1.2").status, EvidenceStatus::Failed);

    // Green: the same fixture, corrected.
    chmod(&root.join("etc/crontab"), 0o600);
    let green = run_linux(root).await;
    assert_eq!(
        row(&green, "2.4.1.2").status,
        EvidenceStatus::Passed,
        "{}",
        row(&green, "2.4.1.2").summary
    );

    // Every other control's verdict and summary are unchanged between the two runs.
    let (red, green) = (rows(&red), rows(&green));
    let changed: Vec<&String> = red.keys().filter(|k| red.get(*k) != green.get(*k)).collect();
    assert_eq!(changed, vec!["2.4.1.2"], "only the violated control may change");
}

#[tokio::test]
async fn sysctl_violation_turns_green_when_fixed() {
    let dir = linux_host();
    let root = dir.path();
    write(root, "proc/sys/fs/suid_dumpable", "2\n");
    let red = run_linux(root).await;
    assert_eq!(row(&red, "1.5.3").status, EvidenceStatus::Failed);
    write(root, "proc/sys/fs/suid_dumpable", "0\n");
    let green = run_linux(root).await;
    assert_eq!(row(&green, "1.5.3").status, EvidenceStatus::Passed);
}

#[tokio::test]
async fn a_missing_input_is_skipped_not_passed() {
    let dir = linux_host();
    std::fs::remove_file(dir.path().join("proc/modules")).unwrap();
    let evidence = run_linux(dir.path()).await;
    let cramfs = row(&evidence, "1.1.1.1");
    assert_eq!(cramfs.status, EvidenceStatus::Skipped);
    assert!(!cramfs.status.counts_as_passed());
    assert!(
        cramfs.summary.contains("exited") && cramfs.summary.contains("/proc/modules"),
        "the reason is recorded: {}",
        cramfs.summary
    );
    assert!(
        cramfs
            .labels
            .get("skip_reason")
            .is_some_and(|reason| reason.contains("/proc/modules")),
        "the skip reason is a label: {:?}",
        cramfs.labels
    );
}

#[tokio::test]
async fn a_write_command_is_refused_before_anything_runs() {
    let yaml = r#"
controls: { version: test, id: cis-refuse, text: test, type: master }
groups:
  - id: "1"
    text: test
    checks:
      - id: "9.9.9"
        text: "a write dressed as a control"
        audit: "rm -rf /"
        tests: { test_items: [ { flag: "x", set: true } ] }
        scored: true
"#;
    let controls = parse_controls(yaml).unwrap();
    let dir = fixture();
    let err = run_controls(&subject(), &controls, CisTarget::Linux, &host(dir.path()), now())
        .await
        .unwrap_err();
    let message = err.to_string();
    assert!(message.contains("9.9.9"), "names the control: {message}");
    assert!(message.contains("rm"), "names the program: {message}");
}

#[tokio::test]
async fn a_manual_or_skipped_control_is_never_a_pass() {
    let dir = linux_host();
    let evidence = run_linux(dir.path()).await;
    let manual = row(&evidence, "1.1.1.10");
    assert_eq!(manual.status, EvidenceStatus::Skipped);
    assert!(!manual.status.counts_as_passed());
    assert_eq!(manual.labels.get("verdict").map(String::as_str), Some("MANUAL"));
}

#[tokio::test]
async fn kube_bench_is_data_only() {
    let dir = linux_host();
    let controls = builtin_controls(CisTarget::Kubernetes).unwrap();
    let evidence = run_controls(
        &subject(),
        &controls,
        CisTarget::Kubernetes,
        &host(dir.path()),
        now(),
    )
    .await
    .unwrap();
    assert_eq!(evidence.len(), controls.control_count());
    for row in &evidence {
        assert_eq!(row.status, EvidenceStatus::Skipped);
        assert!(!row.status.counts_as_passed());
        assert!(row.summary.contains("no Kubernetes cluster"));
    }
}

#[tokio::test]
async fn docker_without_a_socket_is_skipped() {
    let dir = linux_host();
    let controls = builtin_controls(CisTarget::Docker).unwrap();
    let host = CisHost::new(dir.path(), dir.path().join("no/such/docker.sock"));
    let evidence = run_controls(&subject(), &controls, CisTarget::Docker, &host, now())
        .await
        .unwrap();
    for row in &evidence {
        let needs_docker = matches!(
            row.labels.get("control").map(String::as_str),
            Some("2.15" | "2.18")
        );
        if needs_docker {
            assert_eq!(row.status, EvidenceStatus::Skipped, "{}", row.summary);
            assert!(row.summary.contains("docker socket"), "{}", row.summary);
        }
    }
}

#[tokio::test]
async fn the_same_table_and_fixture_are_byte_identical_twice() {
    let dir = linux_host();
    let controls = builtin_controls(CisTarget::Linux).unwrap();
    let subject = subject();
    let first = run_controls(&subject, &controls, CisTarget::Linux, &host(dir.path()), now())
        .await
        .unwrap();
    let second = run_controls(&subject, &controls, CisTarget::Linux, &host(dir.path()), now())
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&second).unwrap()
    );
}

#[tokio::test]
async fn the_profile_path_yields_one_row_per_control() {
    let dir = linux_host();
    let root = dir.path();
    let controls = root.join("controls.yaml");
    std::fs::write(
        &controls,
        r#"
controls: { version: test, id: cis-test, text: test, type: master }
groups:
  - id: "1"
    text: test
    checks:
      - id: "1.1"
        text: "the crontab is private"
        audit: "stat -c %a /etc/crontab"
        tests: { test_items: [ { path: '^(\d+)$', compare: { op: bitmask, value: "600" } } ] }
        scored: true
      - id: "1.2"
        text: "the shadow file does not exist in this fixture"
        audit: "cat /etc/shadow"
        tests: { test_items: [ { path: '^(.*)$', set: true } ] }
        scored: true
"#,
    )
    .unwrap();
    let inventory = root.join("inventory.yaml");
    std::fs::write(
        &inventory,
        format!(
            "root: {}\ndocker_socket: {}\n",
            root.display(),
            root.join("var/run/docker.sock").display()
        ),
    )
    .unwrap();
    let profile = VerificationProfile {
        id: caretaker_domain::ProfileId::new("cis-test".to_owned()),
        description: "control table".to_owned(),
        commands: vec![ProfileCommand::CisBench {
            controls: Some(controls.to_string_lossy().into_owned()),
            target: CisTarget::Linux,
            inventory: Some(inventory.to_string_lossy().into_owned()),
        }],
    };
    let rows = Verifier::default()
        .run_profile(&subject(), &profile, root)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].status, EvidenceStatus::Passed);
    assert_eq!(rows[1].status, EvidenceStatus::Failed);
    assert_eq!(
        rows[0].kind,
        caretaker_domain::evidence::EvidenceKind::PolicyEvaluation
    );
}

#[test]
fn the_profile_command_round_trips_as_json() {
    let command = ProfileCommand::CisBench {
        controls: Some(PathBuf::from("controls/cis-linux/definitions.yaml"))
            .map(|p| p.to_string_lossy().into_owned()),
        target: CisTarget::Docker,
        inventory: None,
    };
    let json = serde_json::to_string(&command).unwrap();
    assert_eq!(serde_json::from_str::<ProfileCommand>(&json).unwrap(), command);
    assert!(json.contains("cis_bench"));
    assert!(json.contains("docker"));
}

fn one_control(id: &str, audit: &str) -> String {
    format!(
        r#"
controls: {{ version: test, id: cis-escape, text: test, type: master }}
groups:
  - id: "1"
    text: test
    checks:
      - id: "{id}"
        text: "reads a path"
        audit: "{audit}"
        tests: {{ test_items: [ {{ path: '^(.*)$', set: true }} ] }}
        scored: true
"#
    )
}

#[tokio::test]
async fn a_relative_path_escape_is_refused() {
    let dir = fixture();
    let root = dir.path().join("host");
    std::fs::create_dir_all(&root).unwrap();
    write(dir.path(), "secret", "outside the host root\n");
    assert!(dir.path().join("secret").is_file());
    let controls = parse_controls(&one_control("9.1", "cat ../secret")).unwrap();
    let err = run_controls(&subject(), &controls, CisTarget::Linux, &host(&root), now())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("9.1"), "names the control: {err}");
    assert!(err.contains("escapes the host root"), "names the escape: {err}");
}

#[tokio::test]
async fn a_symlink_out_of_the_host_root_is_refused() {
    let dir = fixture();
    let root = dir.path().join("host");
    std::fs::create_dir_all(&root).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    write(dir.path(), "outside/secret", "outside the host root\n");
    std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
    let controls = parse_controls(&one_control("9.2", "cat /link/secret")).unwrap();
    let err = run_controls(&subject(), &controls, CisTarget::Linux, &host(&root), now())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("9.2"), "names the control: {err}");
    assert!(err.contains("outside the host root"), "names the escape: {err}");
}
