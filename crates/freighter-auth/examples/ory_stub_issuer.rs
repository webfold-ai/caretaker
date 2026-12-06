//! A local stand-in for `auth.webfold.ai` for live checks: serves a JWKS on loopback and writes ready-to-use `Authorization` header
//! files (mode 0600, one per case) into a directory. It never prints a token or a key; use the files with `curl -H @<file>`.
//!
//! usage: ory_stub_issuer <port> <audience> <dir>
//! Needs `--features ory-testkit`. Not for production.

use freighter_auth::ory_testkit::{Claims, Signer};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

fn write_header(dir: &std::path::Path, name: &str, token: &str) {
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(dir.join(name)).expect("write header file");
    writeln!(file, "Authorization: Bearer {token}").expect("write");
    println!("wrote {name}");
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, port, audience, dir] = args.as_slice() else {
        eprintln!("usage: ory_stub_issuer <port> <audience> <dir>");
        std::process::exit(2);
    };
    let dir = std::path::Path::new(dir);
    let key = Signer::generate("stub-1");
    let imposter = Signer::generate("stub-1");
    let issuer = freighter_auth::ory_testkit::Issuer::start_on(&[&key], port.parse().expect("port")).await;
    let iss = issuer.url.as_str();
    let claims = |iss, aud, sub, exp_in| Claims { iss, aud, sub, exp_in, nbf_in: None };
    write_header(dir, "good", &key.mint(&claims(iss, audience, "stub-reader", 3600)));
    write_header(dir, "good-publisher", &key.mint(&claims(iss, audience, "stub-publisher", 3600)));
    write_header(dir, "wrong-key", &imposter.mint(&claims(iss, audience, "stub-reader", 3600)));
    write_header(dir, "wrong-issuer", &key.mint(&claims("https://elsewhere.invalid", audience, "stub-reader", 3600)));
    write_header(dir, "wrong-audience", &key.mint(&claims(iss, "another-service", "stub-reader", 3600)));
    write_header(dir, "expired", &key.mint(&claims(iss, audience, "stub-reader", -3600)));
    println!("issuer {}", issuer.url);
    std::future::pending::<()>().await;
}
