//! faultbox-auth CLI: seal raw bearer tokens into the keystore format.
//!
//! Usage:
//!   faultbox-seal-token --seed "my-master-seed" \
//!     --name "alice" --token "secret-bearer" \
//!     --scopes faultbox.readwrite > keys.json
//!
//! Prints a single JSON object that can be saved as `$FAULTBOX_KEYS_PATH`.

use faultbox_auth::{KeyStore, Seal};
use hashtrinity::codec::syntax::render_surface;
use std::collections::BTreeMap;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mut seed = String::new();
    let mut name = String::new();
    let mut token = String::new();
    let mut scopes: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => { seed = args[i+1].clone(); i += 2; }
            "--name" => { name = args[i+1].clone(); i += 2; }
            "--token" => { token = args[i+1].clone(); i += 2; }
            "--scopes" => { scopes = args[i+1].split(',').map(|s| s.to_string()).collect(); i += 2; }
            other => return Err(format!("unknown flag: {other}").into()),
        }
    }
    if seed.is_empty() || name.is_empty() || token.is_empty() {
        eprintln!("usage: faultbox-seal-token --seed <S> --name <N> --token <T> [--scopes s1,s2]");
        std::process::exit(2);
    }

    let seal = Seal::from_seed(seed.as_bytes());
    let mut store = KeyStore::empty();
    store.add_raw(&seal, name.clone(), &token, scopes.clone());
    // Render as a JSON object: { "<name>": { "token": "<sealed>", "scopes": [...] } }
    let sealed = store.sealed_for(&name).unwrap_or("").to_string();
    let mut root: BTreeMap<String, hashtrinity::codec::syntax::SyntaxTerm> = BTreeMap::new();
    let mut fields: Vec<(String, hashtrinity::codec::syntax::SyntaxTerm)> = Vec::new();
    fields.push((
        "token".into(),
        hashtrinity::codec::syntax::SyntaxTerm::B(
            hashtrinity::codec::syntax::Atom::Str(sealed)
        ),
    ));
    fields.push((
        "scopes".into(),
        hashtrinity::codec::syntax::SyntaxTerm::Fourth(
            scopes.iter()
                .map(|s| hashtrinity::codec::syntax::SyntaxTerm::B(
                    hashtrinity::codec::syntax::Atom::Str(s.clone())
                ))
                .collect()
        ),
    ));
    root.insert(name, hashtrinity::codec::syntax::SyntaxTerm::Bu(fields));
    let body = render_surface(
        &hashtrinity::codec::syntax::SyntaxTerm::Bu(root.into_iter().collect()),
        hashtrinity::codec::syntax::Surface::Json,
    );
    println!("{body}");
    Ok(())
}
