//! `RespStore` authenticates to an iotaDB server that requires it: `AUTH <key>` first on every connection, the key
//! read from a file (`IOTADB_KEY_FILE`), a loud and specific error when the server wants a key and none is
//! configured. The first group runs against scripted stand-ins; the `#[ignore]` group runs against the REAL
//! authenticating `iotadb-server` (from iotadb#79 and its follow-up) as a child process:
//! `IOTADB_SERVER_BIN=... IOTADB_MINT_KEY_BIN=... cargo test -p caretaker-fleetsec --test auth -- --ignored`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use caretaker_fleetsec::{RespStore, Store, StoreError};

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fleetsec-auth-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A server that plays one scripted reply per connection and records what each connection sent.
fn scripted(replies: Vec<&'static [u8]>) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        // Read what the client sent (AUTH and the command arrive in one write), then reply with every scripted reply.
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).unwrap_or(0);
        seen2.lock().unwrap().push(buf[..n].to_vec());
        for r in replies {
            let _ = s.write_all(r);
        }
    });
    (addr, seen)
}

#[test]
fn a_key_is_sent_as_auth_first_in_the_same_write_as_the_command() {
    let (addr, seen) = scripted(vec![b"+OK\r\n", b"$1\r\nv\r\n"]);
    let store = RespStore::new(addr).with_key("tc_k");
    assert_eq!(store.get("k").unwrap(), Some("v".to_string()));
    let sent = seen.lock().unwrap()[0].clone();
    assert_eq!(
        String::from_utf8(sent).unwrap(),
        "*2\r\n$4\r\nAUTH\r\n$4\r\ntc_k\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n",
        "AUTH, then the command"
    );
}

#[test]
fn without_a_key_nothing_is_sent_but_the_command() {
    let (addr, seen) = scripted(vec![b"$1\r\nv\r\n"]);
    RespStore::new(addr).get("k").unwrap();
    assert_eq!(
        String::from_utf8(seen.lock().unwrap()[0].clone()).unwrap(),
        "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n"
    );
}

#[test]
fn noauth_is_auth_required_wrongpass_is_auth_rejected_and_neither_echoes_the_key() {
    let (addr, _) = scripted(vec![b"-NOAUTH Authentication required.\r\n"]);
    let err = RespStore::new(addr).get("k").unwrap_err();
    assert!(matches!(err, StoreError::AuthRequired(_)), "{err:?}");
    assert!(err.to_string().contains("IOTADB_KEY_FILE"), "{err}");

    let (addr, _) = scripted(vec![
        b"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
    ]);
    let err = RespStore::new(addr)
        .with_key("tc_secret_value")
        .get("k")
        .unwrap_err();
    assert!(matches!(err, StoreError::AuthRejected(_)), "{err:?}");
    assert!(!err.to_string().contains("tc_secret_value"), "{err}");
    assert!(
        !format!("{:?}", RespStore::new("a:1").with_key("tc_secret_value")).contains("tc_secret_value"),
        "Debug never prints the key"
    );
}

#[test]
fn a_key_file_is_read_and_a_missing_or_empty_one_fails_every_command_without_connecting() {
    let d = dir("keyfile");
    let f = d.join("k");
    std::fs::write(&f, "tc_abc\n").unwrap();
    let (addr, seen) = scripted(vec![b"+OK\r\n", b"+OK\r\n"]);
    RespStore::new(addr)
        .with_key_file(f.to_str().unwrap())
        .set("a", "b")
        .unwrap();
    assert!(String::from_utf8(seen.lock().unwrap()[0].clone())
        .unwrap()
        .contains("tc_abc"));

    // An unreachable address: a config error must win over (and never reach) the network.
    for (name, content) in [("empty", Some("  \n")), ("missing", None)] {
        let p = d.join(name);
        if let Some(c) = content {
            std::fs::write(&p, c).unwrap();
        }
        let store = RespStore::new("127.0.0.1:1").with_key_file(p.to_str().unwrap());
        assert!(store.config_error().unwrap().contains("IOTADB_KEY_FILE"));
        let err = store.get("k").unwrap_err();
        assert!(matches!(err, StoreError::Config(_)), "{err:?}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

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

fn start_real(tag: &str) -> (Server, String) {
    let server_bin = std::env::var("IOTADB_SERVER_BIN").expect("set IOTADB_SERVER_BIN");
    let mint_bin = std::env::var("IOTADB_MINT_KEY_BIN").expect("set IOTADB_MINT_KEY_BIN");
    let d = dir(tag);
    std::fs::create_dir_all(d.join("kleis")).unwrap();
    let good = d.join("good.key");
    let out = Command::new(&mint_bin)
        .args([
            d.join("kleis").to_str().unwrap(),
            "acme",
            "fleetsec",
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
        .env("IOTADB_KLEIS_DIR", d.join("kleis"))
        .env("IOTADB_AUTH_TENANT", "acme")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn iotadb-server");
    let addr = format!("127.0.0.1:{resp}");
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(&addr).is_err() {
        assert!(Instant::now() < deadline, "server did not listen");
        std::thread::sleep(Duration::from_millis(50));
    }
    (Server { child, addr, dir: d }, good.to_str().unwrap().to_string())
}

#[test]
#[ignore = "needs IOTADB_SERVER_BIN and IOTADB_MINT_KEY_BIN"]
fn against_the_real_server_no_key_fails_loudly_a_wrong_key_is_rejected_and_the_file_key_reads_and_writes() {
    let (s, good) = start_real("real");

    // No key: the exact failure the operator needs, on a read and on a write.
    let anon = RespStore::new(s.addr.clone());
    for r in [anon.get("k").map(|_| ()), anon.set("k", "v")] {
        let err = r.unwrap_err();
        assert!(matches!(err, StoreError::AuthRequired(_)), "{err:?}");
        assert!(err.to_string().contains("IOTADB_KEY_FILE"), "{err}");
    }

    // A syntactically fine key that kleis does not know.
    let bad = dir("badkey").join("bad.key");
    std::fs::write(&bad, "tc_00000000000000000000000000000000").unwrap();
    let wrong = RespStore::new(s.addr.clone()).with_key_file(bad.to_str().unwrap());
    assert!(matches!(wrong.get("k").unwrap_err(), StoreError::AuthRejected(_)));

    // The minted key, read from its file: every Store operation works and the data is really there.
    let st = RespStore::new(s.addr.clone()).with_key_file(&good);
    assert!(st.config_error().is_none());
    st.set("fleetsec:probe", "v1").unwrap();
    assert_eq!(st.get("fleetsec:probe").unwrap(), Some("v1".to_string()));
    st.rpush("fleetsec:list", "a").unwrap();
    st.rpush("fleetsec:list", "b").unwrap();
    assert_eq!(
        st.lrange_all("fleetsec:list").unwrap(),
        vec!["a".to_string(), "b".to_string()]
    );
    st.hset("fleetsec:h", "f", "x").unwrap();
    assert_eq!(
        st.hgetall("fleetsec:h").unwrap(),
        vec![("f".to_string(), "x".to_string())]
    );
}
