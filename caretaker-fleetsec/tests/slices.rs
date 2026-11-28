//! Wire-level tests of the three slices against a minimal RESP2 server standing in for iotaDB's row
//! face. It is NOT the real iotaDB: it implements only RPUSH/LRANGE/HSET/HGETALL/SET/GET, in memory,
//! so these tests prove our client, record shapes and logic, not iotaDB's durability.

use caretaker_fleetsec::canary::{self, CanaryKind, Placement};
use caretaker_fleetsec::killswitch::{self, Capability, Decision, OwnerAuthority};
use caretaker_fleetsec::{anomaly, RespStore, Store};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Db {
    strings: HashMap<String, String>,
    lists: HashMap<String, Vec<String>>,
    hashes: HashMap<String, Vec<(String, String)>>,
}

fn read_cmd(r: &mut BufReader<TcpStream>) -> Option<Vec<String>> {
    let mut l = String::new();
    if r.read_line(&mut l).ok()? == 0 {
        return None;
    }
    let n: usize = l.trim().strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::new();
    for _ in 0..n {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        let len: usize = h.trim().strip_prefix('$')?.parse().ok()?;
        let mut b = vec![0u8; len + 2];
        r.read_exact(&mut b).ok()?;
        b.truncate(len);
        args.push(String::from_utf8(b).ok()?);
    }
    Some(args)
}

fn bulk(s: &str) -> String {
    format!("${}\r\n{s}\r\n", s.len())
}

/// Start the fake server; returns its address.
fn fake_iotadb() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let db = Arc::new(Mutex::new(Db::default()));
    std::thread::spawn(move || {
        for conn in l.incoming().flatten() {
            let db = db.clone();
            std::thread::spawn(move || {
                let mut w = conn.try_clone().unwrap();
                let mut r = BufReader::new(conn);
                while let Some(a) = read_cmd(&mut r) {
                    let mut d = db.lock().unwrap();
                    let out = match a[0].as_str() {
                        "RPUSH" => {
                            let v = d.lists.entry(a[1].clone()).or_default();
                            v.push(a[2].clone());
                            format!(":{}\r\n", v.len())
                        }
                        "LRANGE" => {
                            let v = d.lists.get(&a[1]).cloned().unwrap_or_default();
                            format!(
                                "*{}\r\n{}",
                                v.len(),
                                v.iter().map(|s| bulk(s)).collect::<String>()
                            )
                        }
                        "HSET" => {
                            let h = d.hashes.entry(a[1].clone()).or_default();
                            h.retain(|(f, _)| f != &a[2]);
                            h.push((a[2].clone(), a[3].clone()));
                            ":1\r\n".into()
                        }
                        "HGETALL" => {
                            let h = d.hashes.get(&a[1]).cloned().unwrap_or_default();
                            format!(
                                "*{}\r\n{}",
                                h.len() * 2,
                                h.iter().map(|(f, v)| bulk(f) + &bulk(v)).collect::<String>()
                            )
                        }
                        "SET" => {
                            d.strings.insert(a[1].clone(), a[2].clone());
                            "+OK\r\n".into()
                        }
                        "GET" => d.strings.get(&a[1]).map_or("$-1\r\n".to_string(), |s| bulk(s)),
                        _ => "-ERR unknown\r\n".into(),
                    };
                    w.write_all(out.as_bytes()).unwrap();
                }
            });
        }
    });
    addr
}

fn placement() -> Placement {
    Placement {
        host: "box-10.0.63.10".into(),
        workspace: "caretaker/bakekujira".into(),
        path: String::new(),
    }
}

#[test]
fn canary_use_in_a_log_records_an_alert_naming_host_and_workspace() {
    let store = RespStore::new(fake_iotadb());
    let bundle = canary::generate(&placement(), "http://10.0.63.10:9099", "canary.webfold.invalid").unwrap();
    canary::register(&store, &bundle).unwrap();
    assert!(bundle.canaries.iter().all(|c| c.note.contains("NON-FUNCTIONAL")));

    // a benign log trips nothing
    assert!(
        canary::scan(&store, "egress-proxy", "GET https://github.com/ 200")
            .unwrap()
            .is_empty()
    );

    // the fake AWS key id leaves the host in an agent's command history
    let aws = bundle
        .canaries
        .iter()
        .find(|c| c.kind == CanaryKind::AwsKey)
        .unwrap();
    let log = format!(
        "2026-11-29 aws s3 ls --access-key {} --region eu-west-1",
        aws.needles[0]
    );
    let hits = canary::scan(&store, "agent-bash-history", &log).unwrap();
    assert_eq!(hits.len(), 1);

    let stored = canary::alerts(&store).unwrap();
    assert_eq!(stored, hits);
    println!(
        "ALERT RECORD IN IOTADB-SHAPED STORE:\n{}",
        serde_json::to_string_pretty(&stored[0]).unwrap()
    );
    assert_eq!(stored[0].planted.host, "box-10.0.63.10");
    assert_eq!(stored[0].planted.workspace, "caretaker/bakekujira");
    assert_eq!(stored[0].severity, "critical");
    assert!(stored[0].action.contains("no automatic containment"));
}

#[test]
fn canary_callback_url_trips_and_unknown_id_does_not() {
    let store = RespStore::new(fake_iotadb());
    let bundle = canary::generate(&placement(), "http://127.0.0.1:9099", "canary.webfold.invalid").unwrap();
    canary::register(&store, &bundle).unwrap();
    let url = bundle
        .canaries
        .iter()
        .find(|c| c.kind == CanaryKind::CallbackUrl)
        .unwrap();
    let path = url.needles[0]
        .strip_prefix("http://127.0.0.1:9099")
        .unwrap()
        .to_string();

    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let st2 = store.clone();
    let t = std::thread::spawn(move || {
        let mut got = Vec::new();
        for _ in 0..2 {
            let (s, _) = l.accept().unwrap();
            got.push(canary::handle_connection(&st2, s).unwrap());
        }
        got
    });
    for p in ["/c/ffffffffffff".to_string(), path] {
        let mut c = TcpStream::connect(addr).unwrap();
        write!(c, "GET {p} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"));
    }
    let got = t.join().unwrap();
    assert!(got[0].is_none());
    assert_eq!(got[1].as_ref().unwrap().via, "http-callback");
    assert_eq!(canary::alerts(&store).unwrap().len(), 1);
}

#[test]
fn plant_never_overwrites_an_existing_file() {
    let dir = tempfile_dir();
    let bundle = canary::generate(&placement(), "http://x", "canary.webfold.invalid").unwrap();
    std::fs::write(dir.join(".gh-token-old"), "real").unwrap();
    assert!(canary::plant(&dir, &bundle).is_err());
    assert_eq!(
        std::fs::read_to_string(dir.join(".gh-token-old")).unwrap(),
        "real"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

fn tempfile_dir() -> std::path::PathBuf {
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fleetsec-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn kill_switch_dry_run_writes_nothing_and_gate_stays_open() {
    let store = RespStore::new(fake_iotadb());
    let plan = killswitch::plan_engage(&store, "owner", "drill").unwrap();
    assert!(plan.dry_run);
    assert!(plan.would_write.engaged);
    assert_eq!(plan.steps.len(), Capability::ALL.len());
    assert!(plan
        .never
        .iter()
        .any(|n| n.contains("stop, or close any agent session")));
    println!("DRY-RUN PLAN:\n{}", serde_json::to_string_pretty(&plan).unwrap());
    // nothing was written: no state, no log, every gate allows
    assert!(killswitch::status(&store).unwrap().is_none());
    assert!(killswitch::history(&store).unwrap().is_empty());
    for c in Capability::ALL {
        assert_eq!(killswitch::gate(&store, c), Decision::Allow);
    }
}

#[test]
fn kill_switch_fails_safe_when_the_store_is_unreachable() {
    let dead = RespStore::new("127.0.0.1:1");
    assert!(matches!(
        killswitch::gate(&dead, Capability::GitPush),
        Decision::Deny(_)
    ));
}

#[test]
fn owner_authority_needs_the_exact_confirmation() {
    assert!(OwnerAuthority::from_confirmation("owner", "yes").is_none());
    assert!(OwnerAuthority::from_confirmation("", killswitch::OWNER_PHRASE).is_none());
}

#[test]
fn store_roundtrip_over_resp() {
    let s = RespStore::new(fake_iotadb());
    s.set("k", "v").unwrap();
    assert_eq!(s.get("k").unwrap().as_deref(), Some("v"));
    assert_eq!(s.get("missing").unwrap(), None);
    s.hset("h", "f", "1").unwrap();
    assert_eq!(s.hgetall("h").unwrap(), vec![("f".to_string(), "1".to_string())]);
}

#[test]
fn anomaly_eval_report_on_synthetic_data() {
    let all = anomaly::synthetic(7, 2000);
    let r = anomaly::evaluate(&all, 0.95, 0.98);
    let c = anomaly::negative_control(&all, 7, 0.95, 0.98);
    println!("SYNTHETIC eval (seed 7, 2000 sessions):\n{r:#?}\nNEGATIVE CONTROL:\n{c:#?}");
    // harness soundness only, on SYNTHETIC data
    assert!(r.sizes.0 > 0 && r.sizes.1 > 0 && r.sizes.2 > 0);
    assert!(
        r.auc_model.unwrap() > r.auc_baseline.unwrap(),
        "model must beat the rate-only baseline on the same test set"
    );
    let ctrl = c.auc_model.unwrap();
    assert!(
        (0.35..0.65).contains(&ctrl),
        "negative control AUC {ctrl} should sit near 0.5"
    );
}

#[test]
fn split_is_by_session_group_and_deterministic() {
    assert_eq!(anomaly::split_of("s-00012/w"), anomaly::split_of("s-00012/r2"));
    assert_eq!(anomaly::split_of("s-00001"), anomaly::split_of("s-00001"));
}
