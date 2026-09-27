use faultbox_auth::{KeyStore, Seal};

#[test]
fn seal_then_verify_roundtrip() {
    let seal = Seal::from_seed(b"shared-master-seed");
    let mut store = KeyStore::empty();
    store.add_raw(&seal, "alice".into(), "secret-bearer", vec!["faultbox.read".into()]);
    store.add_raw(&seal, "bob".into(), "another-bearer", vec!["faultbox.write".into()]);

    let alice = store.verify(&seal, "secret-bearer").expect("alice verifies");
    assert_eq!(alice.name, "alice");
    assert!(alice.has_scope("faultbox.read"));
    assert!(!alice.has_scope("faultbox.write"));

    let bob = store.verify(&seal, "another-bearer").expect("bob verifies");
    assert_eq!(bob.name, "bob");
    assert!(!bob.has_scope("faultbox.read"));
    assert!(bob.has_scope("faultbox.write"));

    assert!(store.verify(&seal, "wrong-bearer").is_none());

    let wrong_seal = Seal::from_seed(b"different-seed");
    assert!(store.verify(&wrong_seal, "secret-bearer").is_none());
}

#[test]
fn sealed_blob_round_trip_through_json_file() {
    let seal = Seal::from_seed(b"shared-master-seed");
    let mut store = KeyStore::empty();
    store.add_raw(&seal, "alice".into(), "secret-bearer", vec!["faultbox.read".into()]);
    let sealed = store.sealed_for("alice").unwrap().to_string();

    let body = format!(
        r#"{{"alice":{{"token":"{}","scopes":["faultbox.read"]}}}}"#,
        sealed
    );
    let dir = std::env::temp_dir();
    let path = dir.join("faultbox-auth-test.json");
    std::fs::write(&path, &body).unwrap();
    let loaded = KeyStore::from_file(path.to_str().unwrap()).unwrap();
    let key = loaded.verify(&seal, "secret-bearer").expect("loaded key verifies");
    assert_eq!(key.name, "alice");
    assert!(key.has_scope("faultbox.read"));
    std::fs::remove_file(&path).ok();
}

#[test]
fn faultbox_seal_token_cli_produces_loadable_json() {
    use std::process::Command;
    let bin = std::env::var("FAULTBOX_SEAL_TOKEN_BIN")
        .unwrap_or_else(|_| "/home/ctown/.cache/cargo-target/release/faultbox-seal-token".to_string());
    let out = Command::new(&bin)
        .args(["--seed", "test-seed", "--name", "alice", "--token", "tok-1", "--scopes", "faultbox.readwrite"])
        .output()
        .expect("faultbox-seal-token must be built (run `cargo build --release` first)");
    assert!(out.status.success(), "faultbox-seal-token failed: {:?}", out);
    let body = String::from_utf8(out.stdout).unwrap();
    let dir = std::env::temp_dir();
    let path = dir.join("faultbox-auth-cli-test.json");
    std::fs::write(&path, &body).unwrap();
    let seal = Seal::from_seed(b"test-seed");
    let loaded = KeyStore::from_file(path.to_str().unwrap()).unwrap();
    let key = loaded.verify(&seal, "tok-1").expect("CLI-produced key verifies");
    assert_eq!(key.name, "alice");
    assert!(key.has_scope("faultbox.readwrite"));
    std::fs::remove_file(&path).ok();
}
