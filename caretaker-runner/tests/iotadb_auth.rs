//! `IotadbPort` against the REAL authenticating `iotadb-server` (iotaDB#79 and its follow-up) as a child process:
//! no key fails loudly naming `IOTADB_KEY_FILE`, an unknown key is refused, the key from its file submits.
//! `IOTADB_SERVER_BIN=... IOTADB_MINT_KEY_BIN=... cargo test -p caretaker-runner --test iotadb_auth -- --ignored`

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use caretaker_runner::runner_protocol::{JobId, JobSpec, NetworkPolicy, ResourceLimits, TrustClass};
use caretaker_runner::{IotadbPort, JobPort};

struct Server {
    child: Child,
    addr: String,
    dir: PathBuf,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn spec() -> JobSpec {
    JobSpec {
        job_id: JobId::new(),
        executor: "oci".to_string(),
        image: "alpine:3.20".to_string(),
        command: vec!["true".to_string()],
        env: Vec::new(),
        workdir: None,
        trust_class: TrustClass::Trusted,
        network: NetworkPolicy::None,
        resources: ResourceLimits::default(),
        timeout_secs: Some(30),
        source: None,
    }
}

#[tokio::test]
#[ignore = "needs IOTADB_SERVER_BIN and IOTADB_MINT_KEY_BIN"]
async fn no_key_fails_loudly_an_unknown_key_is_refused_and_the_file_key_submits() {
    let server_bin = std::env::var("IOTADB_SERVER_BIN").expect("set IOTADB_SERVER_BIN");
    let mint_bin = std::env::var("IOTADB_MINT_KEY_BIN").expect("set IOTADB_MINT_KEY_BIN");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("runner-auth-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("kleis")).unwrap();
    let good = dir.join("good.key");
    let out = Command::new(&mint_bin)
        .args([
            dir.join("kleis").to_str().unwrap(),
            "acme",
            "runner",
            good.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mint: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (http, resp, pg) = (port(), port(), port());
    let child = Command::new(&server_bin)
        .args([http.to_string(), resp.to_string(), pg.to_string()])
        .env_clear()
        .env("IOTADB_EPHEMERAL", "1")
        .env("IOTADB_KLEIS_DIR", dir.join("kleis"))
        .env("IOTADB_AUTH_TENANT", "acme")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn iotadb-server");
    let s = Server {
        child,
        addr: format!("127.0.0.1:{resp}"),
        dir,
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(&s.addr).is_err() {
        assert!(Instant::now() < deadline, "server did not listen");
        std::thread::sleep(Duration::from_millis(50));
    }

    // No key.
    let anon = IotadbPort::new(s.addr.clone(), "q", b"sign".to_vec());
    let err = anon.submit(&spec()).await.unwrap_err().to_string();
    assert!(
        err.contains("requires authentication") && err.contains("IOTADB_KEY_FILE"),
        "{err}"
    );

    // A key kleis does not know.
    let wrong = IotadbPort::with_iotadb_key(
        s.addr.clone(),
        "q",
        b"sign".to_vec(),
        Some("tc_00000000000000000000000000000000".into()),
    );
    let err = wrong.submit(&spec()).await.unwrap_err().to_string();
    assert!(err.contains("refused this client's key"), "{err}");

    // The minted key, read from its file.
    let key = std::fs::read_to_string(&good).unwrap().trim().to_string();
    let ok = IotadbPort::with_iotadb_key(s.addr.clone(), "q", b"sign".to_vec(), Some(key));
    ok.submit(&spec()).await.expect("an authenticated submit");
}
