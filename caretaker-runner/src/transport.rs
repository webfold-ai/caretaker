//! The real transport: a [`JobPort`] over roadrunner's `lease-client-iotadb` queue client, and the
//! environment opt-in that builds a [`RemoteRunner`] from it.
//!
//! Off by default: with `CARETAKER_RUNNER` unset, [`RemoteRunner::from_env`] returns `Ok(None)` and
//! verification stays local. Set but misconfigured is an **error**, never a silent fallback to the
//! local runner. Only references are read from the environment: an iotadb address and the *path* of
//! a file holding the HMAC signing key. No key value is accepted from the environment.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use lease_client_iotadb::{IotadbConfig, IotadbLeaseClient};
use runner_protocol::{JobId, JobResult, JobSpec};

use crate::{JobPort, RemoteRunner, RunnerError};

pub const ENV_SWITCH: &str = "CARETAKER_RUNNER";
pub const ENV_ADDR: &str = "CARETAKER_RUNNER_IOTADB_ADDR";
pub const ENV_KEY_FILE: &str = "CARETAKER_RUNNER_SIGNING_KEY_FILE";
/// Optional: the file holding the iotadb key (scope `iotadb:access`) for an iotadb that requires authentication.
pub const ENV_IOTADB_KEY_FILE: &str = "IOTADB_KEY_FILE";
pub const ENV_IMAGE: &str = "CARETAKER_RUNNER_IMAGE";
pub const ENV_EXECUTOR: &str = "CARETAKER_RUNNER_EXECUTOR";
pub const ENV_REPO_URL: &str = "CARETAKER_RUNNER_REPO_URL";
pub const ENV_QUEUE: &str = "CARETAKER_RUNNER_QUEUE";
pub const ENV_REGISTRY: &str = "CARETAKER_RUNNER_REGISTRY";
pub const ENV_REGISTRY_INDEX: &str = "CARETAKER_RUNNER_REGISTRY_INDEX";
pub const ENV_REGISTRY_PROVIDER: &str = "CARETAKER_RUNNER_REGISTRY_CREDENTIAL_PROVIDER";
const DEFAULT_QUEUE: &str = "tq";

/// Submits to and awaits results from an iotadb queue that `lore-runner` workers serve.
pub struct IotadbPort {
    client: IotadbLeaseClient,
}

impl std::fmt::Debug for IotadbPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IotadbPort").finish_non_exhaustive()
    }
}

impl IotadbPort {
    #[must_use]
    pub fn new(addr: impl Into<String>, queue: impl Into<String>, signing_key: Vec<u8>) -> Self {
        Self::with_iotadb_key(addr, queue, signing_key, None)
    }

    /// Like [`Self::new`], sending `AUTH <iotadb_key>` on every connection to an iotadb that requires a key.
    #[must_use]
    pub fn with_iotadb_key(
        addr: impl Into<String>,
        queue: impl Into<String>,
        signing_key: Vec<u8>,
        iotadb_key: Option<String>,
    ) -> Self {
        let mut cfg = IotadbConfig::new(addr, queue, signing_key);
        cfg.iotadb_key = iotadb_key;
        Self {
            client: IotadbLeaseClient::new(cfg),
        }
    }
}

#[async_trait]
impl JobPort for IotadbPort {
    async fn submit(&self, spec: &JobSpec) -> Result<(), RunnerError> {
        self.client
            .submit_job(spec)
            .await
            .map_err(|e| RunnerError::Transport(e.to_string()))
    }

    async fn await_result(&self, job: JobId, timeout: Duration) -> Result<JobResult, RunnerError> {
        self.client
            .await_result(&job.to_string(), Duration::from_secs(2), timeout)
            .await
            .map_err(|e| RunnerError::Transport(e.to_string()))
    }
}

impl RemoteRunner {
    /// `Ok(None)` when `CARETAKER_RUNNER` is unset (the default: local). `Err` when it is set but the
    /// configuration is wrong; the message names variables, never values.
    pub fn from_env() -> Result<Option<Self>, RunnerError> {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    /// [`Self::from_env`] with the lookup injected, so tests do not touch the process environment.
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, RunnerError> {
        let Some(switch) = get(ENV_SWITCH).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        if switch != "roadrunner" {
            return Err(RunnerError::Config(format!(
                "{ENV_SWITCH} must be `roadrunner` or unset"
            )));
        }
        let need = |name: &str| {
            get(name)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| RunnerError::Config(format!("{ENV_SWITCH}=roadrunner needs {name}")))
        };
        let addr = need(ENV_ADDR)?;
        let key_file = need(ENV_KEY_FILE)?;
        let image = need(ENV_IMAGE)?;
        let repo_url = need(ENV_REPO_URL)?;
        let executor = match get(ENV_EXECUTOR).filter(|v| !v.is_empty()) {
            None => crate::RemoteExecutor::Oci,
            Some(v) => crate::RemoteExecutor::parse(&v).ok_or_else(|| {
                RunnerError::Config(format!("{ENV_EXECUTOR} must be `oci` or `microvm` (or unset)"))
            })?,
        };
        let queue = get(ENV_QUEUE)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_QUEUE.to_owned());
        let key = read_key(Path::new(&key_file))?;
        let iotadb_key = match get(ENV_IOTADB_KEY_FILE).filter(|v| !v.trim().is_empty()) {
            Some(path) => Some(read_iotadb_key(Path::new(path.trim()))?),
            None => None,
        };
        let port = Arc::new(IotadbPort::with_iotadb_key(addr, queue, key, iotadb_key));
        let mut runner = Self::new(port, image, repo_url).with_executor(executor);
        if let Some(name) = get(ENV_REGISTRY).filter(|v| !v.is_empty()) {
            let index = need(ENV_REGISTRY_INDEX)?;
            let mut registry = crate::Registry::new(&name, &index)?;
            if let Some(p) = get(ENV_REGISTRY_PROVIDER).filter(|v| !v.is_empty()) {
                registry = registry.with_credential_provider(p);
            }
            runner = runner.with_registry(&registry);
        }
        Ok(Some(runner))
    }
}

/// The iotadb key from its file (trimmed, never echoed). A named file that cannot be read or is empty is a
/// configuration error: the runner must not start unauthenticated against a server that wants a key.
fn read_iotadb_key(path: &Path) -> Result<String, RunnerError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        RunnerError::Config(format!(
            "{ENV_IOTADB_KEY_FILE}: cannot read {}: {}",
            path.display(),
            e.kind()
        ))
    })?;
    let key = raw.trim();
    if key.is_empty() {
        return Err(RunnerError::Config(format!(
            "{ENV_IOTADB_KEY_FILE}: the key file is empty"
        )));
    }
    Ok(key.to_owned())
}

fn read_key(path: &Path) -> Result<Vec<u8>, RunnerError> {
    let mut bytes = std::fs::read(path).map_err(|e| {
        RunnerError::Config(format!(
            "{ENV_KEY_FILE}: cannot read {}: {}",
            path.display(),
            e.kind()
        ))
    })?;
    while bytes.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(RunnerError::Config(format!(
            "{ENV_KEY_FILE}: the key file is empty"
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use caretaker_domain::identifier::GitSha;
    use runner_core::LeaseClient;
    use runner_protocol::JobOutcome;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn the_remote_runner_is_off_unless_the_switch_is_set() {
        assert!(RemoteRunner::from_vars(vars(&[])).unwrap().is_none());
        // Everything else set, switch absent: still off.
        let v = vars(&[
            (ENV_ADDR, "127.0.0.1:1"),
            (ENV_IMAGE, "i"),
            (ENV_REPO_URL, "https://x/y"),
        ]);
        assert!(RemoteRunner::from_vars(v).unwrap().is_none());
        assert!(RemoteRunner::from_vars(vars(&[(ENV_SWITCH, "")]))
            .unwrap()
            .is_none());
    }

    #[test]
    fn the_executor_is_parsed_and_an_unknown_one_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("k");
        std::fs::write(&key, "k\n").unwrap();
        let base = |executor: Option<&str>| {
            let mut pairs = vec![
                (ENV_SWITCH, "roadrunner"),
                (ENV_ADDR, "127.0.0.1:1"),
                (ENV_IMAGE, "m1-8g"),
                (ENV_REPO_URL, "https://github.com/webfold-ai/caretaker"),
                (ENV_KEY_FILE, key.to_str().unwrap()),
            ];
            if let Some(e) = executor {
                pairs.push((ENV_EXECUTOR, e));
            }
            vars(&pairs)
        };
        use crate::RemoteExecutor;
        assert_eq!(
            RemoteRunner::from_vars(base(None)).unwrap().unwrap().executor(),
            RemoteExecutor::Oci,
            "unset means oci"
        );
        assert_eq!(
            RemoteRunner::from_vars(base(Some("oci")))
                .unwrap()
                .unwrap()
                .executor(),
            RemoteExecutor::Oci
        );
        assert_eq!(
            RemoteRunner::from_vars(base(Some("microvm")))
                .unwrap()
                .unwrap()
                .executor(),
            RemoteExecutor::Microvm
        );
        let e = RemoteRunner::from_vars(base(Some("firecracker"))).unwrap_err();
        assert!(matches!(e, RunnerError::Config(_)), "{e}");
        assert!(e.to_string().contains(ENV_EXECUTOR), "{e}");
    }

    #[test]
    fn a_misconfigured_switch_fails_closed_and_never_prints_a_value() {
        assert!(matches!(
            RemoteRunner::from_vars(vars(&[(ENV_SWITCH, "yes")])),
            Err(RunnerError::Config(_))
        ));
        let e = RemoteRunner::from_vars(vars(&[(ENV_SWITCH, "roadrunner")]))
            .unwrap_err()
            .to_string();
        assert!(e.contains(ENV_ADDR));
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.key");
        let v = vars(&[
            (ENV_SWITCH, "roadrunner"),
            (ENV_ADDR, "127.0.0.1:1"),
            (ENV_IMAGE, "i"),
            (ENV_REPO_URL, "https://x/y"),
            (ENV_KEY_FILE, missing.to_str().unwrap()),
        ]);
        assert!(matches!(RemoteRunner::from_vars(v), Err(RunnerError::Config(_))));
        let empty = dir.path().join("empty.key");
        std::fs::write(&empty, "\n").unwrap();
        let v = vars(&[
            (ENV_SWITCH, "roadrunner"),
            (ENV_ADDR, "a"),
            (ENV_IMAGE, "i"),
            (ENV_REPO_URL, "https://x/y"),
            (ENV_KEY_FILE, empty.to_str().unwrap()),
        ]);
        assert!(RemoteRunner::from_vars(v).is_err());
    }

    #[test]
    fn a_registry_without_an_index_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("k");
        std::fs::write(&key, "k\n").unwrap();
        let v = vars(&[
            (ENV_SWITCH, "roadrunner"),
            (ENV_ADDR, "a"),
            (ENV_IMAGE, "i"),
            (ENV_REPO_URL, "https://x/y"),
            (ENV_KEY_FILE, key.to_str().unwrap()),
            (ENV_REGISTRY, "freighter"),
        ]);
        let e = RemoteRunner::from_vars(v).unwrap_err().to_string();
        assert!(e.contains(ENV_REGISTRY_INDEX));
    }

    #[test]
    fn the_iotadb_key_file_is_optional_but_a_named_bad_one_fails_closed_naming_the_variable() {
        let dir = tempfile::tempdir().unwrap();
        let signing = dir.path().join("sign");
        std::fs::write(&signing, "s\n").unwrap();
        let base = |extra: Option<&str>| {
            let mut pairs = vec![
                (ENV_SWITCH, "roadrunner"),
                (ENV_ADDR, "127.0.0.1:1"),
                (ENV_IMAGE, "i"),
                (ENV_REPO_URL, "https://x/y"),
                (ENV_KEY_FILE, signing.to_str().unwrap()),
            ];
            if let Some(p) = extra {
                pairs.push((ENV_IOTADB_KEY_FILE, p));
            }
            vars(&pairs)
        };
        // Unset: fine (a server without authentication needs none).
        assert!(RemoteRunner::from_vars(base(None)).unwrap().is_some());
        // Set and good.
        let good = dir.path().join("iotadb.key");
        std::fs::write(&good, "tc_example\n").unwrap();
        assert!(RemoteRunner::from_vars(base(Some(good.to_str().unwrap())))
            .unwrap()
            .is_some());
        // Set but missing or empty: an error that names IOTADB_KEY_FILE, never a silent unauthenticated run.
        let empty = dir.path().join("empty");
        std::fs::write(&empty, " \n").unwrap();
        for p in [dir.path().join("absent"), empty] {
            let e = RemoteRunner::from_vars(base(Some(p.to_str().unwrap()))).unwrap_err();
            assert!(matches!(e, RunnerError::Config(_)));
            assert!(e.to_string().contains(ENV_IOTADB_KEY_FILE), "{e}");
        }
    }

    #[test]
    fn a_complete_configuration_builds_a_runner_without_exposing_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("k");
        std::fs::write(&key, "super-secret-key\n").unwrap();
        let v = vars(&[
            (ENV_SWITCH, "roadrunner"),
            (ENV_ADDR, "127.0.0.1:1"),
            (ENV_IMAGE, "rust:1.89"),
            (ENV_REPO_URL, "https://github.com/webfold-ai/caretaker"),
            (ENV_KEY_FILE, key.to_str().unwrap()),
        ]);
        let r = RemoteRunner::from_vars(v).unwrap().expect("configured");
        assert!(!format!("{r:?}").contains("super-secret-key"));
    }

    /// A just-enough RESP server: SET (with PX), GET, DEL, RPUSH, BLPOP. The real iotadb server is
    /// exercised by roadrunner's own tests; this keeps caretaker from linking iotadb.
    async fn fake_resp_server() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let kv: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let lists: Arc<Mutex<HashMap<String, VecDeque<Vec<u8>>>>> = Arc::default();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let (kv, lists) = (kv.clone(), lists.clone());
                tokio::spawn(async move {
                    let (r, mut w) = sock.into_split();
                    let mut r = BufReader::new(r);
                    while let Some(args) = read_cmd(&mut r).await {
                        let name = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                        let key = args
                            .get(1)
                            .map(|k| String::from_utf8_lossy(k).into_owned())
                            .unwrap_or_default();
                        let out: Vec<u8> = match name.as_str() {
                            "SET" => {
                                kv.lock().unwrap().insert(key, args[2].clone());
                                b"+OK\r\n".to_vec()
                            }
                            "GET" => match kv.lock().unwrap().get(&key) {
                                Some(v) => bulk(v),
                                None => b"$-1\r\n".to_vec(),
                            },
                            "DEL" => {
                                let n = i32::from(kv.lock().unwrap().remove(&key).is_some());
                                format!(":{n}\r\n").into_bytes()
                            }
                            "RPUSH" => {
                                let mut l = lists.lock().unwrap();
                                let q = l.entry(key).or_default();
                                q.push_back(args[2].clone());
                                format!(":{}\r\n", q.len()).into_bytes()
                            }
                            "BLPOP" => {
                                let popped =
                                    lists.lock().unwrap().get_mut(&key).and_then(VecDeque::pop_front);
                                match popped {
                                    Some(v) => {
                                        let mut o = b"*2\r\n".to_vec();
                                        o.extend(bulk(key.as_bytes()));
                                        o.extend(bulk(&v));
                                        o
                                    }
                                    None => {
                                        tokio::time::sleep(Duration::from_millis(200)).await;
                                        b"$-1\r\n".to_vec()
                                    }
                                }
                            }
                            _ => b"-ERR unknown\r\n".to_vec(),
                        };
                        if w.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    fn bulk(v: &[u8]) -> Vec<u8> {
        let mut o = format!("${}\r\n", v.len()).into_bytes();
        o.extend_from_slice(v);
        o.extend_from_slice(b"\r\n");
        o
    }

    async fn read_cmd<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> Option<Vec<Vec<u8>>> {
        let mut line = String::new();
        if r.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let n: usize = line.trim().strip_prefix('*')?.parse().ok()?;
        let mut args = Vec::with_capacity(n);
        for _ in 0..n {
            line.clear();
            r.read_line(&mut line).await.ok()?;
            let len: usize = line.trim().strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0u8; len + 2];
            r.read_exact(&mut buf).await.ok()?;
            buf.truncate(len);
            args.push(buf);
        }
        Some(args)
    }

    /// submit -> a worker (roadrunner's own `LeaseClient`) claims and reports -> await, through the
    /// real `lease-client-iotadb` and the real `IotadbPort`, against the fake RESP server above.
    #[tokio::test]
    async fn submit_and_await_round_trip_through_the_queue() {
        let addr = fake_resp_server().await;
        let key = b"round-trip-key".to_vec();
        let port = Arc::new(IotadbPort::new(addr.clone(), "tq", key.clone()));
        let runner = RemoteRunner::new(port, "rust:1.89", "https://github.com/webfold-ai/caretaker")
            .with_wait(Duration::from_secs(10));

        let worker = tokio::spawn(async move {
            let client = IotadbLeaseClient::new(IotadbConfig::new(addr, "tq", key));
            let caps = runner_core::host_capabilities::probe("w1".to_owned(), vec!["oci".to_owned()]);
            for _ in 0..50 {
                if let Some(lease) = client.poll_lease(&caps).await.unwrap() {
                    assert_eq!(lease.job.command, ["cargo", "check", "--workspace"]);
                    let now = chrono::Utc::now();
                    let result = JobResult {
                        job_id: lease.job.job_id,
                        lease_id: lease.lease_id,
                        outcome: JobOutcome::Failed { exit_code: 101 },
                        started_at: now,
                        finished_at: now,
                        output: None,
                    };
                    client.report_result(&result).await.unwrap();
                    return;
                }
            }
            panic!("no job reached the worker");
        });

        let out = runner
            .run_cargo("check --workspace", &GitSha::new(SHA.to_owned()))
            .await
            .unwrap();
        worker.await.unwrap();
        assert!(!out.passed);
        assert_eq!(out.exit_code, 101);
    }

    #[tokio::test]
    async fn an_unreachable_queue_is_a_transport_error_not_a_pass() {
        let port = Arc::new(IotadbPort::new("127.0.0.1:1", "tq", b"k".to_vec()));
        let runner = RemoteRunner::new(port, "rust:1.89", "https://github.com/webfold-ai/caretaker");
        let e = runner
            .run_cargo("check", &GitSha::new(SHA.to_owned()))
            .await
            .unwrap_err();
        assert!(matches!(e, RunnerError::Transport(_)));
    }
}
