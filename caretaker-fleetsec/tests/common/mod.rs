//! The minimal RESP2 stand-in for iotaDB used by the integration tests (NOT the real iotaDB).
#![allow(dead_code)]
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
pub fn fake_iotadb() -> String {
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
