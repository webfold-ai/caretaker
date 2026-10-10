//! A [`Deployer`] for a single Docker host: run the pinned image, hardened, and tell the edge
//! where it listens.
//!
//! This is the self-hosted path. It is deliberately small: one container per
//! `(hostname, digest)`, started detached with a random host port that Docker assigns and we
//! read back, so there is no port table to get wrong. The edge reaches it at
//! `http://<advertise_host>:<port>`.
//!
//! What it refuses and what it always sets:
//! - only `repo@sha256:<64 hex>` references: a mutable tag is never run;
//! - never `--privileged`, never the host network or PID namespace, never a mounted docker
//!   socket or any host path;
//! - a read-only root filesystem with a small `/tmp`, all capabilities dropped,
//!   `no-new-privileges`, a non-root user, and memory / CPU / PID limits;
//! - the container's published port binds only `bind_addr` (default loopback), so a workload is
//!   reachable through the edge and not around it.
//!
//! Re-deploying a digest that is already running reuses it (so a retried promote is a no-op),
//! and only the newest few containers per hostname are kept: enough for the edge to roll back,
//! not a pile of old versions.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::ports::{DeployRequest, Deployer};

/// Run docker commands. A trait so the deployer can be tested without a daemon.
#[async_trait]
pub trait DockerCli: Send + Sync {
    /// Run `docker <args>`; `Ok(stdout)` (trimmed) on success, `Err(stderr)` otherwise.
    async fn run(&self, args: &[String]) -> Result<String, String>;
}

/// The real `docker` binary.
pub struct SystemDocker;

#[async_trait]
impl DockerCli for SystemDocker {
    async fn run(&self, args: &[String]) -> Result<String, String> {
        // `docker run` may have to pull a large image.
        let out = tokio::time::timeout(
            Duration::from_secs(600),
            tokio::process::Command::new("docker")
                .args(args)
                .stdin(std::process::Stdio::null())
                // When the timeout drops this future the CLI process must die with it, not run
                // on and create a container nobody is tracking.
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| {
            format!(
                "docker {} timed out",
                args.first().map_or("", String::as_str)
            )
        })?
        .map_err(|e| format!("cannot run docker: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

#[derive(Debug, Clone)]
pub struct DockerDeployerConfig {
    /// The address the edge uses to reach published ports, e.g. `127.0.0.1` when `edge-lb` runs
    /// on the same host, or this host's private address otherwise.
    pub advertise_host: String,
    /// The interface the published port binds. Loopback unless the edge is on another host.
    pub bind_addr: String,
    /// The port the workload listens on inside the container.
    pub container_port: u16,
    pub memory: String,
    pub cpus: String,
    pub pids_limit: u32,
    /// How many containers to keep per hostname (the live one, its predecessor, one spare).
    pub keep: usize,
}

impl DockerDeployerConfig {
    #[must_use]
    pub fn new(advertise_host: impl Into<String>) -> Self {
        Self {
            advertise_host: advertise_host.into(),
            bind_addr: "127.0.0.1".to_string(),
            container_port: 8080,
            memory: "512m".to_string(),
            cpus: "1.0".to_string(),
            pids_limit: 256,
            keep: 3,
        }
    }
}

pub struct DockerDeployer {
    cfg: DockerDeployerConfig,
    docker: Arc<dyn DockerCli>,
}

/// `repo@sha256:<64 hex>` with a conservative repository part.
#[must_use]
pub fn is_digest_ref(image: &str) -> bool {
    let Some((repo, digest)) = image.split_once('@') else {
        return false;
    };
    let hex_ok = digest.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    hex_ok
        && !repo.is_empty()
        && !repo.starts_with('-')
        && repo.len() <= 255
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
}

/// Container name for a hostname + image digest: stable, so a redeploy finds it, and unique per
/// hostname. The readable prefix is lossy (punctuation becomes `-`, long names are cut), so two
/// distinct hostnames could share it; the hash of the **full** hostname keeps them apart, which
/// matters because a container is reused by name and removed by hostname label.
fn container_name(hostname: &str, image: &str) -> String {
    let digest = image.rsplit(':').next().unwrap_or("");
    let short: String = digest.chars().take(12).collect();
    let host: String = hostname
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    let hash = &hex::encode(Sha256::digest(hostname.as_bytes()))[..10];
    format!("tc-{host}-{hash}-{short}")
}

/// The host port from `docker port` output (`0.0.0.0:49153` or `127.0.0.1:49153`, possibly with
/// an IPv6 second line).
#[must_use]
pub fn parse_published_port(output: &str) -> Option<u16> {
    output
        .lines()
        .next()?
        .rsplit(':')
        .next()?
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
}

impl DockerDeployer {
    #[must_use]
    pub fn new(cfg: DockerDeployerConfig, docker: Arc<dyn DockerCli>) -> Self {
        Self { cfg, docker }
    }

    /// The `docker run` argument list for `req`. Public so the hardening can be asserted.
    pub fn run_args(&self, req: &DeployRequest, name: &str) -> Result<Vec<String>, String> {
        if !is_digest_ref(&req.image) {
            return Err(format!(
                "{:?} is not a repo@sha256:<digest> reference; refusing to run a mutable image",
                req.image
            ));
        }
        let c = &self.cfg;
        let mut a: Vec<String> = ["run", "--detach", "--name", name]
            .iter()
            .map(ToString::to_string)
            .collect();
        let mut flag = |k: &str, v: String| {
            a.push(k.to_string());
            a.push(v);
        };
        flag("--user", "65534:65534".into());
        flag("--memory", c.memory.clone());
        flag("--cpus", c.cpus.clone());
        flag("--pids-limit", c.pids_limit.to_string());
        flag("--cap-drop", "ALL".into());
        flag("--security-opt", "no-new-privileges".into());
        flag("--tmpfs", "/tmp:rw,noexec,nosuid,size=64m".into());
        flag("--restart", "unless-stopped".into());
        flag("--label", format!("tascloud.hostname={}", req.hostname));
        flag("--label", format!("tascloud.project={}", req.project));
        flag(
            "--label",
            format!(
                "tascloud.digest={}",
                req.image.rsplit('@').next().unwrap_or("")
            ),
        );
        flag(
            "--publish",
            format!("{}::{}", c.bind_addr, c.container_port),
        );
        a.push("--read-only".to_string());
        a.push(req.image.clone());
        Ok(a)
    }

    async fn published_port(&self, name: &str) -> Result<u16, String> {
        let out = self
            .docker
            .run(&[
                "port".to_string(),
                name.to_string(),
                format!("{}/tcp", self.cfg.container_port),
            ])
            .await?;
        parse_published_port(&out)
            .ok_or_else(|| format!("docker reported no published port for {name}: {out:?}"))
    }

    async fn remove_quietly(&self, name: &str) {
        let _ = self
            .docker
            .run(&["rm".into(), "--force".into(), name.to_string()])
            .await;
    }

    /// Remove all but the newest `keep` containers for a hostname.
    async fn prune(&self, hostname: &str) {
        let listed = self
            .docker
            .run(&[
                "ps".into(),
                "--all".into(),
                "--filter".into(),
                format!("label=tascloud.hostname={hostname}"),
                "--format".into(),
                "{{.Names}}".into(),
            ])
            .await
            .unwrap_or_default();
        // `docker ps` lists newest first.
        for old in listed
            .lines()
            .filter(|l| !l.trim().is_empty())
            .skip(self.cfg.keep)
        {
            let _ = self
                .docker
                .run(&["rm".into(), "--force".into(), old.trim().to_string()])
                .await;
        }
    }
}

#[async_trait]
impl Deployer for DockerDeployer {
    async fn deploy(&self, req: &DeployRequest) -> Result<String, String> {
        let name = container_name(&req.hostname, &req.image);
        let args = self.run_args(req, &name)?;

        // Already running this exact digest for this hostname? Reuse it.
        let running = self
            .docker
            .run(&[
                "inspect".into(),
                "--format".into(),
                "{{.State.Running}}".into(),
                name.clone(),
            ])
            .await
            .is_ok_and(|s| s == "true");
        if !running {
            // A stopped leftover with our name would block `run`; clear it (ignore "no such").
            let _ = self
                .docker
                .run(&["rm".into(), "--force".into(), name.clone()])
                .await;
            if let Err(e) = self.docker.run(&args).await {
                // A run that timed out or failed midway may still have created the container;
                // remove it so a failed deploy leaves nothing running.
                self.remove_quietly(&name).await;
                return Err(format!("docker run failed: {e}"));
            }
        }
        let port = match self.published_port(&name).await {
            Ok(p) => p,
            Err(e) => {
                // Running but unreachable is worse than not running.
                if !running {
                    self.remove_quietly(&name).await;
                }
                return Err(e);
            }
        };
        self.prune(&req.hostname).await;
        Ok(format!("http://{}:{port}", self.cfg.advertise_host))
    }

    async fn retire(&self, hostname: &str) -> Result<(), String> {
        let listed = self
            .docker
            .run(&[
                "ps".into(),
                "--all".into(),
                "--filter".into(),
                format!("label=tascloud.hostname={hostname}"),
                "--format".into(),
                "{{.Names}}".into(),
            ])
            .await?;
        for name in listed.lines().map(str::trim).filter(|l| !l.is_empty()) {
            self.docker
                .run(&["rm".into(), "--force".into(), name.to_string()])
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::ports::Environment;

    const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    /// Scripted docker: records every call; answers `inspect` / `port` / `ps` from fields.
    struct FakeDocker {
        calls: Mutex<Vec<Vec<String>>>,
        running: Mutex<bool>,
        port_output: String,
        ps_output: String,
        fail_run: bool,
    }

    impl FakeDocker {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                running: Mutex::new(false),
                port_output: "127.0.0.1:49153\n[::1]:49153".to_string(),
                ps_output: String::new(),
                fail_run: false,
            }
        }
        fn verbs(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| c[0].clone())
                .collect()
        }
    }

    #[async_trait]
    impl DockerCli for FakeDocker {
        async fn run(&self, args: &[String]) -> Result<String, String> {
            self.calls.lock().unwrap().push(args.to_vec());
            match args[0].as_str() {
                "inspect" => {
                    if *self.running.lock().unwrap() {
                        Ok("true".into())
                    } else {
                        Err("No such object".into())
                    }
                }
                "run" if self.fail_run => Err("pull access denied".into()),
                "run" => {
                    *self.running.lock().unwrap() = true;
                    Ok("abc123".into())
                }
                "port" => Ok(self.port_output.clone()),
                "ps" => Ok(self.ps_output.clone()),
                _ => Ok(String::new()),
            }
        }
    }

    fn req() -> DeployRequest {
        DeployRequest {
            project: "acme/site".into(),
            slug: "site".into(),
            environment: Environment::Preview,
            hostname: "site--feat-x.tascloud.dev".into(),
            image: format!("registry.example/tenants/site@{DIGEST}"),
        }
    }

    fn deployer(docker: Arc<FakeDocker>) -> DockerDeployer {
        DockerDeployer::new(DockerDeployerConfig::new("10.0.0.7"), docker)
    }

    #[tokio::test]
    async fn it_runs_the_pinned_digest_hardened_and_returns_the_published_target() {
        let d = Arc::new(FakeDocker::new());
        let target = deployer(d.clone()).deploy(&req()).await.unwrap();
        assert_eq!(target, "http://10.0.0.7:49153");

        let run = d
            .calls
            .lock()
            .unwrap()
            .iter()
            .find(|c| c[0] == "run")
            .cloned()
            .unwrap();
        let has = |a: &str| run.iter().any(|x| x == a);
        let after = |k: &str| run.iter().position(|x| x == k).map(|i| run[i + 1].clone());
        for flag in ["--detach", "--read-only"] {
            assert!(has(flag), "missing {flag}: {run:?}");
        }
        assert_eq!(after("--user").as_deref(), Some("65534:65534"));
        assert_eq!(after("--cap-drop").as_deref(), Some("ALL"));
        assert_eq!(
            after("--security-opt").as_deref(),
            Some("no-new-privileges")
        );
        assert_eq!(
            after("--publish").as_deref(),
            Some("127.0.0.1::8080"),
            "binds loopback, port assigned by docker"
        );
        assert!(
            after("--pids-limit").is_some()
                && after("--memory").is_some()
                && after("--cpus").is_some()
        );
        assert_eq!(
            run.last().unwrap(),
            &req().image,
            "the image is the last argument, by digest"
        );
    }

    #[tokio::test]
    async fn nothing_it_runs_can_escape_the_container() {
        let d = Arc::new(FakeDocker::new());
        deployer(d.clone()).deploy(&req()).await.unwrap();
        // Exact argument matches: `--pid` must not trip over the legitimate `--pids-limit`.
        let forbidden = [
            "--privileged",
            "--network",
            "--net",
            "--pid",
            "--ipc",
            "--uts",
            "--userns",
            "--volume",
            "-v",
            "--mount",
            "--device",
            "--cap-add",
            "--security-opt=seccomp=unconfined",
        ];
        for call in d.calls.lock().unwrap().iter() {
            for arg in call {
                let key = arg.split('=').next().unwrap_or(arg);
                assert!(!forbidden.contains(&key), "{key} in {call:?}");
                assert!(!arg.contains("docker.sock"), "{arg} in {call:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_mutable_tag_is_never_run() {
        let d = Arc::new(FakeDocker::new());
        let mut r = req();
        for bad in [
            "registry.example/site:latest",
            "registry.example/site",
            "registry.example/site@sha256:abc",
            "--privileged@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "x@md5:1111111111111111111111111111111111111111111111111111111111111111",
        ] {
            r.image = bad.to_string();
            assert!(deployer(d.clone()).deploy(&r).await.is_err(), "{bad}");
        }
        assert!(d.verbs().is_empty(), "docker was never touched");
    }

    #[tokio::test]
    async fn redeploying_a_running_digest_reuses_it() {
        let d = Arc::new(FakeDocker::new());
        let dep = deployer(d.clone());
        let first = dep.deploy(&req()).await.unwrap();
        let second = dep.deploy(&req()).await.unwrap();
        assert_eq!(first, second);
        assert_eq!(
            d.verbs().iter().filter(|v| *v == "run").count(),
            1,
            "started exactly once"
        );
    }

    #[tokio::test]
    async fn a_failed_run_is_an_error_not_a_made_up_target() {
        let mut f = FakeDocker::new();
        f.fail_run = true;
        let e = deployer(Arc::new(f)).deploy(&req()).await.unwrap_err();
        assert!(e.contains("pull access denied"), "{e}");
    }

    #[tokio::test]
    async fn only_the_newest_few_containers_per_hostname_are_kept() {
        let mut f = FakeDocker::new();
        f.ps_output = "tc-new\ntc-prev\ntc-spare\ntc-old1\ntc-old2".to_string();
        let d = Arc::new(f);
        deployer(d.clone()).deploy(&req()).await.unwrap();
        let removed: Vec<String> = d
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c[0] == "rm" && c[2].starts_with("tc-old"))
            .map(|c| c[2].clone())
            .collect();
        assert_eq!(removed, vec!["tc-old1", "tc-old2"]);
    }

    #[tokio::test]
    async fn retiring_a_hostname_removes_all_its_containers_and_only_its_own() {
        let mut f = FakeDocker::new();
        f.ps_output = "tc-a\ntc-b".to_string();
        let d = Arc::new(f);
        deployer(d.clone())
            .retire("site--feat-x.tascloud.dev")
            .await
            .unwrap();
        let calls = d.calls.lock().unwrap().clone();
        assert!(calls[0]
            .join(" ")
            .contains("label=tascloud.hostname=site--feat-x.tascloud.dev"));
        let rms: Vec<_> = calls
            .iter()
            .filter(|c| c[0] == "rm")
            .map(|c| c[2].clone())
            .collect();
        assert_eq!(rms, vec!["tc-a", "tc-b"]);
    }

    #[test]
    fn container_names_are_stable_safe_and_digest_scoped() {
        let n = container_name("site--feat-x.tascloud.dev", &req().image);
        assert!(
            n.starts_with("tc-site--feat-x-tascloud-dev-") && n.ends_with("-111111111111"),
            "{n}"
        );
        assert_eq!(n, container_name("site--feat-x.tascloud.dev", &req().image));
        let long = container_name(&"a.".repeat(100), &req().image);
        assert!(long.len() <= 3 + 40 + 1 + 10 + 1 + 12, "{long}");
        assert!(long.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    }

    #[test]
    fn distinct_hostnames_never_share_a_container_name() {
        // Same lossy prefix (punctuation -> '-', cut at 40 chars), different hostnames.
        let a = container_name("site.feat.tascloud.dev", &req().image);
        let b = container_name("site-feat-tascloud.dev", &req().image);
        assert_ne!(a, b, "dots and dashes must not collide");
        let long_a = container_name(&format!("{}a.tascloud.dev", "x".repeat(60)), &req().image);
        let long_b = container_name(&format!("{}b.tascloud.dev", "x".repeat(60)), &req().image);
        assert_ne!(
            long_a, long_b,
            "names cut at the same length must still differ"
        );
    }

    #[tokio::test]
    async fn a_failed_run_removes_whatever_it_half_created() {
        let mut f = FakeDocker::new();
        f.fail_run = true;
        let d = Arc::new(f);
        deployer(d.clone()).deploy(&req()).await.unwrap_err();
        let verbs = d.verbs();
        let run_at = verbs.iter().position(|v| v == "run").unwrap();
        assert!(
            verbs[run_at + 1..].iter().any(|v| v == "rm"),
            "an rm must follow the failed run: {verbs:?}"
        );
    }

    #[test]
    fn published_ports_parse() {
        assert_eq!(parse_published_port("0.0.0.0:49153"), Some(49153));
        assert_eq!(
            parse_published_port("127.0.0.1:32768\n[::]:32768"),
            Some(32768)
        );
        assert_eq!(parse_published_port(""), None);
        assert_eq!(parse_published_port("0.0.0.0:0"), None);
        assert_eq!(parse_published_port("garbage"), None);
    }
}
