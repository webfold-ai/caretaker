//! Low-level `docker` CLI subprocess wrappers. Adapted from rustwide's `SandboxBuilder`/
//! `Container` pattern (`src/cmd/sandbox/mod.rs` — see `THIRD-PARTY-NOTICES.md`): create a
//! container with `docker create` (kept alive via `sleep infinity` rather than one `docker run`
//! per command), `docker start` it, run the job's command via `docker exec` so the container
//! stays reusable, then `docker rm -f` to tear down. No Docker client library — shells to the
//! real `docker` binary directly, matching rustwide's own choice and this workspace's other
//! executors' style (`saga`'s `tofu-runner` shells to the real `tofu` binary the same way).

use std::process::Stdio;
use std::time::Duration;

use runner_protocol::{JobSpec, NetworkPolicy};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use runner_core::docker_ref::is_safe_docker_identifier;
use runner_core::{EventSink, OutputStream};

/// Fixed non-root uid:gid every job's container runs as — the practical, achievable form of
/// "rootless where possible" this crate implements: the Docker *daemon* itself may still run as
/// root (making it truly rootless is a host-level configuration this crate doesn't control), but
/// the job's own process never runs as root inside its container. A named limitation, not
/// silently ignored: a job that needs to write outside `/tmp` or expects a real `HOME` may fail
/// under this default — a per-job uid override is a natural follow-up, not yet built.
const NONROOT_USER: &str = "65534:65534";

/// Where the checked-out source appears inside the container.
pub(crate) const WORKSPACE_MOUNT: &str = "/workspace";

/// The job's working directory inside the container: the mount, then the source `subdir`, then
/// the job's own relative `workdir`. All three were validated to contain no `..`.
fn container_workdir(spec: &JobSpec) -> String {
    let mut path = WORKSPACE_MOUNT.to_string();
    let sub = spec.source.as_ref().map(|s| s.subdir.as_str()).unwrap_or("");
    for part in [sub, spec.workdir.as_deref().unwrap_or("")] {
        let part = part.trim_matches('/');
        if !part.is_empty() {
            path.push('/');
            path.push_str(part);
        }
    }
    path
}

#[derive(Debug, thiserror::Error)]
pub enum DockerCliError {
    #[error("image {0:?} is not a safe docker identifier")]
    UnsafeImage(String),
    #[error("failed to spawn docker: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("docker {command} failed: {stderr}")]
    CommandFailed { command: String, stderr: String },
}

async fn run_capture(args: &[String]) -> Result<String, DockerCliError> {
    let out = Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(DockerCliError::Spawn)?;
    if !out.status.success() {
        return Err(DockerCliError::CommandFailed {
            command: args.join(" "),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// `docker create` args for `spec` — the mount/limit/network flag mapping rustwide's
/// `SandboxBuilder::create` does, minus mounts (this crate's v1 has no source-checkout concept
/// yet — see the crate doc's "what's not here" section) plus the rootless `--user` default
/// rustwide doesn't need (it uses the *host* user, not a fixed non-root one, since it trusts the
/// sandboxed Rust build; this crate's jobs are less trusted by default).
/// Where an `Allowlist` job attaches: the per-job `--internal` network and the proxy on its gateway.
#[derive(Debug, Clone)]
pub(crate) struct EgressAttach {
    pub network: String,
    pub proxy_url: String,
}

#[cfg(test)]
fn create_args(spec: &JobSpec, workspace: Option<&std::path::Path>) -> Vec<String> {
    create_args_with(spec, workspace, None)
}

fn create_args_with(spec: &JobSpec, workspace: Option<&std::path::Path>, egress: Option<&EgressAttach>) -> Vec<String> {
    let mut args = vec!["create".to_string()];

    if let Some(bytes) = spec.resources.memory_limit_bytes {
        args.push("-m".to_string());
        args.push(bytes.to_string());
    }
    if let Some(cpu) = spec.resources.cpu_limit {
        args.push("--cpus".to_string());
        args.push(cpu.to_string());
    }
    if let Some((start, end)) = spec.resources.cpuset_cpus {
        args.push("--cpuset-cpus".to_string());
        args.push(format!("{start}-{end}"));
    }

    match &spec.network {
        NetworkPolicy::None => {
            args.push("--network".to_string());
            args.push("none".to_string());
        }
        // Allowlist: the container joins a per-job `--internal` network (no route out) whose only
        // reachable peer is the egress proxy, which enforces the host:port list. With no proxy
        // attached (or an empty list) it is `--network none`, never wider than asked.
        NetworkPolicy::Allowlist { hosts } => match egress {
            Some(att) if !hosts.is_empty() => {
                args.push("--network".to_string());
                args.push(att.network.clone());
            }
            _ => {
                args.push("--network".to_string());
                args.push("none".to_string());
            }
        },
        // Only reachable for TrustClass::Trusted jobs -- runner_protocol::JobSpec::validate
        // already refuses Unrestricted on an untrusted job before this is ever called.
        NetworkPolicy::Unrestricted => {}
    }

    args.push("--user".to_string());
    args.push(NONROOT_USER.to_string());

    // The pinned source, checked out on the host by `runner_core::source`, is the only mount:
    // read-write so builds can write `target/`/`node_modules`, and nothing else from the host.
    if let Some(dir) = workspace {
        args.push("-v".to_string());
        args.push(format!("{}:{WORKSPACE_MOUNT}", dir.display()));
        args.push("-w".to_string());
        args.push(container_workdir(spec));
    }

    for (k, v) in &spec.env {
        args.push("-e".to_string());
        args.push(format!("{k}={v}"));
    }
    if let (Some(att), NetworkPolicy::Allowlist { hosts }) = (egress, &spec.network) {
        if !hosts.is_empty() {
            for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
                args.push("-e".to_string());
                args.push(format!("{k}={}", att.proxy_url));
            }
            // Nothing is exempt from the proxy: an empty NO_PROXY keeps a tool from going direct.
            for k in ["NO_PROXY", "no_proxy"] {
                args.push("-e".to_string());
                args.push(format!("{k}="));
            }
        }
    }

    args.push(spec.image.clone());
    // Keep the container alive so `run`'s `docker exec` can execute into it; the real command
    // never runs as PID 1 this way, matching rustwide's own reasoning for the same pattern.
    args.push("sleep".to_string());
    args.push("infinity".to_string());
    args
}

/// Create and start a container for `spec`. Returns the new container's id.
pub(crate) async fn create_and_start(
    spec: &JobSpec,
    workspace: Option<&std::path::Path>,
    egress: Option<&EgressAttach>,
) -> Result<String, DockerCliError> {
    if !is_safe_docker_identifier(&spec.image) {
        return Err(DockerCliError::UnsafeImage(spec.image.clone()));
    }
    if let Some(dir) = workspace {
        // `-v host:container[:opts]` splits on `:` and `,`; a path containing either would let a
        // crafted directory name smuggle mount options.
        let d = dir.to_string_lossy();
        if d.contains([':', ',']) {
            return Err(DockerCliError::UnsafeImage(format!("workspace path {d}")));
        }
    }
    let id = run_capture(&create_args_with(spec, workspace, egress)).await?;
    run_capture(&["start".to_string(), id.clone()]).await?;
    Ok(id)
}

pub(crate) struct ExecOutcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

/// Run `command` inside `container_id` via `docker exec`, streaming each stdout/stderr line
/// through `events` as it arrives (not buffered until the command finishes). `timeout` bounds the
/// whole call: on expiry the local `docker exec` client process is killed (best-effort) and
/// `timed_out: true` is returned -- the job's process may still be running inside the container
/// at that point, but the container is force-removed by `cleanup` regardless, so nothing leaks
/// past that point.
pub(crate) async fn exec_streaming(
    container_id: &str,
    command: &[String],
    events: &dyn EventSink,
    timeout: Option<Duration>,
) -> Result<ExecOutcome, DockerCliError> {
    let mut args = vec!["exec".to_string(), container_id.to_string()];
    args.extend(command.iter().cloned());

    let mut child = Command::new("docker")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(DockerCliError::Spawn)?;
    let stdout = child.stdout.take().expect("stdout was piped");
    let stderr = child.stderr.take().expect("stderr was piped");
    let mut stdout_lines = BufReader::new(stdout).lines();
    let mut stderr_lines = BufReader::new(stderr).lines();

    let wait_and_drain = async {
        let read_stdout = async {
            while let Ok(Some(line)) = stdout_lines.next_line().await {
                events.emit_line(OutputStream::Stdout, &line);
            }
        };
        let read_stderr = async {
            while let Ok(Some(line)) = stderr_lines.next_line().await {
                events.emit_line(OutputStream::Stderr, &line);
            }
        };
        tokio::join!(read_stdout, read_stderr);
        child.wait().await
    };

    let status = match timeout {
        Some(d) => match tokio::time::timeout(d, wait_and_drain).await {
            Ok(status) => status.map_err(DockerCliError::Spawn)?,
            Err(_elapsed) => {
                let _ = child.kill().await;
                return Ok(ExecOutcome { exit_code: None, timed_out: true });
            }
        },
        None => wait_and_drain.await.map_err(DockerCliError::Spawn)?,
    };

    Ok(ExecOutcome { exit_code: status.code(), timed_out: false })
}

/// `docker rm -f` -- idempotent: a container that's already gone is not an error, matching the
/// same idempotency contract `saga`'s `helm-runner`/`docker-runner` document for their own
/// delete/destroy phases (see `tascloud-saga-galvanize-runner-architecture`).
pub(crate) async fn remove(container_id: &str) -> Result<(), DockerCliError> {
    let out = Command::new("docker")
        .args(["rm", "-f", container_id])
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(DockerCliError::Spawn)?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.to_ascii_lowercase().contains("no such container") {
        return Ok(());
    }
    Err(DockerCliError::CommandFailed {
        command: format!("rm -f {container_id}"),
        stderr: stderr.trim().to_string(),
    })
}

/// `docker network create --internal NAME`: a bridge with no route to the outside.
pub(crate) async fn create_internal_network(name: &str) -> Result<(), DockerCliError> {
    run_capture(&["network".to_string(), "create".to_string(), "--internal".to_string(), name.to_string()]).await.map(|_| ())
}

/// The gateway address of `name`: the host side of the bridge, where the proxy listens.
pub(crate) async fn network_gateway(name: &str) -> Result<std::net::IpAddr, DockerCliError> {
    let out = run_capture(&[
        "network".to_string(),
        "inspect".to_string(),
        "-f".to_string(),
        "{{(index .IPAM.Config 0).Gateway}}".to_string(),
        name.to_string(),
    ])
    .await?;
    out.parse().map_err(|_| DockerCliError::CommandFailed { command: format!("network inspect {name}"), stderr: format!("no gateway address in {out:?}") })
}

/// `docker network rm`, idempotent.
pub(crate) async fn remove_network(name: &str) -> Result<(), DockerCliError> {
    match run_capture(&["network".to_string(), "rm".to_string(), name.to_string()]).await {
        Err(DockerCliError::CommandFailed { stderr, .. }) if stderr.to_ascii_lowercase().contains("not found") || stderr.to_ascii_lowercase().contains("no such network") => Ok(()),
        other => other.map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use runner_protocol::{JobId, ResourceLimits, TrustClass};

    use super::*;

    fn spec(network: NetworkPolicy, resources: ResourceLimits) -> JobSpec {
        JobSpec {
            job_id: JobId::new(),
            executor: "oci".to_string(),
            image: "alpine:3.20".to_string(),
            command: vec!["echo".to_string(), "hi".to_string()],
            env: vec![("FOO".to_string(), "bar".to_string())],
            workdir: None,
            trust_class: TrustClass::Trusted,
            network,
            resources,
            timeout_secs: None,
            source: None,
        }
    }

    #[test]
    fn none_network_maps_to_network_none_flag() {
        let args = create_args(&spec(NetworkPolicy::None, ResourceLimits::default()), None);
        let idx = args.iter().position(|a| a == "--network").expect("--network present");
        assert_eq!(args[idx + 1], "none");
    }

    fn allow(hosts: &[&str]) -> NetworkPolicy {
        NetworkPolicy::Allowlist { hosts: hosts.iter().map(|h| (*h).to_string()).collect() }
    }

    #[test]
    fn allowlist_without_a_proxy_or_with_no_hosts_is_network_none() {
        for (net, att) in [(allow(&["registry.example.com"]), None), (allow(&[]), Some(&att()))] {
            let args = create_args_with(&spec(net, ResourceLimits::default()), None, att);
            let idx = args.iter().position(|a| a == "--network").expect("--network present");
            assert_eq!(args[idx + 1], "none");
            assert!(!args.iter().any(|a| a.starts_with("HTTPS_PROXY")));
        }
    }

    fn att() -> EgressAttach {
        EgressAttach { network: "lore-job-x".to_string(), proxy_url: "http://172.20.0.1:3128".to_string() }
    }

    #[test]
    fn allowlist_with_a_proxy_joins_the_internal_network_and_points_every_tool_at_it() {
        let a = att();
        let args = create_args_with(&spec(allow(&["registry.example.com"]), ResourceLimits::default()), None, Some(&a));
        let idx = args.iter().position(|x| x == "--network").unwrap();
        assert_eq!(args[idx + 1], "lore-job-x");
        for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            assert!(args.contains(&format!("{k}=http://172.20.0.1:3128")), "{k}");
        }
        assert!(args.contains(&"NO_PROXY=".to_string()));
    }

    #[test]
    fn unrestricted_network_omits_the_network_flag_entirely() {
        let args = create_args(&spec(NetworkPolicy::Unrestricted, ResourceLimits::default()), None);
        assert!(!args.contains(&"--network".to_string()));
    }

    #[test]
    fn every_job_gets_the_nonroot_user_flag() {
        let args = create_args(&spec(NetworkPolicy::None, ResourceLimits::default()), None);
        let idx = args.iter().position(|a| a == "--user").expect("--user present");
        assert_eq!(args[idx + 1], NONROOT_USER);
    }

    #[test]
    fn resource_limits_map_to_the_expected_docker_flags() {
        let resources = ResourceLimits {
            memory_limit_bytes: Some(536_870_912),
            cpu_limit: Some(1.5),
            cpuset_cpus: Some((0, 1)),
        };
        let args = create_args(&spec(NetworkPolicy::None, resources), None);
        assert_eq!(args[args.iter().position(|a| a == "-m").unwrap() + 1], "536870912");
        assert_eq!(args[args.iter().position(|a| a == "--cpus").unwrap() + 1], "1.5");
        assert_eq!(
            args[args.iter().position(|a| a == "--cpuset-cpus").unwrap() + 1],
            "0-1"
        );
    }

    #[test]
    fn env_vars_are_passed_through_as_dash_e_pairs() {
        let args = create_args(&spec(NetworkPolicy::None, ResourceLimits::default()), None);
        let idx = args.iter().position(|a| a == "-e").expect("-e present");
        assert_eq!(args[idx + 1], "FOO=bar");
    }

    #[test]
    fn no_argument_anywhere_ever_mounts_the_docker_socket() {
        // Defense in depth: even though this crate never builds a mount list at all yet, assert
        // the invariant directly so a future change that adds mounts can't silently regress it.
        let args = create_args(&spec(NetworkPolicy::None, ResourceLimits::default()), None);
        assert!(!args.iter().any(|a| a.contains("docker.sock")));
    }

    fn with_source(subdir: &str, workdir: Option<&str>) -> JobSpec {
        let mut s = spec(NetworkPolicy::None, ResourceLimits::default());
        s.source = Some(runner_protocol::SourceSpec {
            repo_url: "https://github.com/acme/site.git".to_string(),
            commit: "a".repeat(40),
            subdir: subdir.to_string(),
        });
        s.workdir = workdir.map(str::to_string);
        s
    }

    #[test]
    fn no_source_means_no_mount_and_no_workdir_flag() {
        let args = create_args(&spec(NetworkPolicy::None, ResourceLimits::default()), None);
        assert!(!args.contains(&"-v".to_string()));
        assert!(!args.contains(&"-w".to_string()));
    }

    #[test]
    fn the_workspace_is_the_only_mount_and_the_job_starts_in_it() {
        let dir = std::path::Path::new("/tmp/lore-ws-abc");
        let args = create_args(&with_source("", None), Some(dir));
        let mounts: Vec<_> = args.iter().enumerate().filter(|(_, a)| *a == "-v").collect();
        assert_eq!(mounts.len(), 1, "exactly one mount");
        assert_eq!(args[mounts[0].0 + 1], "/tmp/lore-ws-abc:/workspace");
        let w = args.iter().position(|a| a == "-w").expect("-w present");
        assert_eq!(args[w + 1], "/workspace");
        assert!(!args.iter().any(|a| a.contains("docker.sock")));
    }

    #[test]
    fn subdir_and_workdir_compose_under_the_mount() {
        let dir = std::path::Path::new("/tmp/lore-ws-abc");
        let args = create_args(&with_source("apps/web", Some("packages/ui")), Some(dir));
        let w = args.iter().position(|a| a == "-w").expect("-w present");
        assert_eq!(args[w + 1], "/workspace/apps/web/packages/ui");
        let args = create_args(&with_source("/apps/web/", None), Some(dir));
        let w = args.iter().position(|a| a == "-w").expect("-w present");
        assert_eq!(args[w + 1], "/workspace/apps/web");
    }

    #[tokio::test]
    async fn a_workspace_path_that_could_smuggle_mount_options_is_refused() {
        for bad in ["/tmp/a:b", "/tmp/a,b"] {
            let r = create_and_start(&with_source("", None), Some(std::path::Path::new(bad)), None).await;
            assert!(matches!(r, Err(DockerCliError::UnsafeImage(_))), "{bad}");
        }
    }

    #[test]
    fn the_container_is_kept_alive_via_sleep_infinity_not_run_once() {
        let args = create_args(&spec(NetworkPolicy::None, ResourceLimits::default()), None);
        assert_eq!(args.last().unwrap(), "infinity");
        assert_eq!(args[args.len() - 2], "sleep");
    }
}
