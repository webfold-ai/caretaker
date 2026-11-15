//! Print the keys-file entry for a bearer token: `faultbox-seal-token --seed S --name N --token T [--scopes a,b]`.

use caretaker_chaos::auth::KeyStore;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut seed, mut name, mut token, mut scopes) =
        (String::new(), String::new(), String::new(), Vec::new());
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--seed" => seed = value()?,
            "--name" => name = value()?,
            "--token" => token = value()?,
            "--scopes" => scopes = value()?.split(',').map(str::to_owned).collect(),
            other => anyhow::bail!("unknown flag: {other}"),
        }
    }
    if seed.is_empty() || name.is_empty() || token.is_empty() {
        eprintln!("usage: faultbox-seal-token --seed <S> --name <N> --token <T> [--scopes s1,s2]");
        std::process::exit(2);
    }
    let mut store = KeyStore::empty();
    store.add_raw(seed.as_bytes(), &name, &token, scopes);
    println!("{}", serde_json::to_string_pretty(&store.to_json())?);
    Ok(())
}
