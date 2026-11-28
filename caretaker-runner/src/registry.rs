//! A private cargo registry (freighter) that a remote job resolves crates from.
//!
//! What a job gets: the registry's sparse index URL as `CARGO_REGISTRIES_<NAME>_INDEX`, and an
//! egress **allowlist** of that one host. What a job never gets: a token value. A `JobSpec` is signed
//! and stored in the queue, so a secret in it would sit in iotadb; the credential reaches cargo
//! through a credential-provider *reference* (`CARGO_REGISTRIES_<NAME>_CREDENTIAL_PROVIDER`, e.g.
//! `cargo:token-from-stdout <command>`) that the runner image resolves from its own secret store.
//!
//! Dependencies must name the registry per dependency (`foo = { version = "1", registry = "freighter" }`).
//! Cargo has no environment form of source replacement, so a whole-workspace `replace-with` needs a
//! `.cargo/config.toml` baked into the image.
//!
//! **Enforcement gap (roadrunner):** [`NetworkPolicy::Allowlist`] is carried by `JobSpec`, but
//! `executor-oci` maps it to `--network none` until an egress proxy exists, so a job built with this
//! registry cannot reach it yet. See the caretaker PR for the exact change.

use runner_protocol::NetworkPolicy;

use crate::RunnerError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    name: String,
    index_url: String,
    credential_provider: Option<String>,
}

impl Registry {
    /// `name` is the cargo registry name (`[a-z0-9_-]+`); `index_url` a `sparse+https://host/...` URL.
    pub fn new(name: &str, index_url: &str) -> Result<Self, RunnerError> {
        let ok_name = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !ok_name {
            return Err(RunnerError::Config(format!(
                "registry name must match [a-z0-9_-]+, got {name:?}"
            )));
        }
        let rest = index_url.strip_prefix("sparse+https://").ok_or_else(|| {
            RunnerError::Config("registry index must be a `sparse+https://` URL".to_owned())
        })?;
        let host = rest.split(['/', ':']).next().unwrap_or_default();
        if host.is_empty() || host.contains(char::is_whitespace) || index_url.contains('@') {
            return Err(RunnerError::Config(
                "registry index has no valid host, or embeds credentials".to_owned(),
            ));
        }
        Ok(Self {
            name: name.to_owned(),
            index_url: index_url.to_owned(),
            credential_provider: None,
        })
    }

    /// A credential-provider reference (a command line cargo runs inside the job). Not a token.
    #[must_use]
    pub fn with_credential_provider(mut self, provider: impl Into<String>) -> Self {
        self.credential_provider = Some(provider.into());
        self
    }

    #[must_use]
    pub fn host(&self) -> String {
        let rest = self.index_url.trim_start_matches("sparse+https://");
        rest.split(['/', ':']).next().unwrap_or_default().to_owned()
    }

    fn env_name(&self, field: &str) -> String {
        format!(
            "CARGO_REGISTRIES_{}_{field}",
            self.name.to_ascii_uppercase().replace('-', "_")
        )
    }

    /// The environment entries for the job. Never a token.
    #[must_use]
    pub fn env(&self) -> Vec<(String, String)> {
        let mut env = vec![(self.env_name("INDEX"), self.index_url.clone())];
        if let Some(p) = &self.credential_provider {
            env.push((self.env_name("CREDENTIAL_PROVIDER"), p.clone()));
        }
        env
    }

    /// Egress to the registry host only.
    #[must_use]
    pub fn network(&self) -> NetworkPolicy {
        NetworkPolicy::Allowlist {
            hosts: vec![self.host()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_carries_the_index_and_a_provider_reference_but_no_token() {
        let r = Registry::new("freighter", "sparse+https://crates.webfold.example/index/")
            .unwrap()
            .with_credential_provider("cargo:token-from-stdout freighter-token");
        let env = r.env();
        assert_eq!(
            env[0],
            (
                "CARGO_REGISTRIES_FREIGHTER_INDEX".to_owned(),
                "sparse+https://crates.webfold.example/index/".to_owned()
            )
        );
        assert_eq!(env[1].0, "CARGO_REGISTRIES_FREIGHTER_CREDENTIAL_PROVIDER");
        assert!(env.iter().all(|(k, _)| !k.ends_with("_TOKEN")));
    }

    #[test]
    fn the_network_is_that_one_host_not_general_egress() {
        let r = Registry::new("my-reg", "sparse+https://crates.example:8443/index/").unwrap();
        assert_eq!(
            r.network(),
            NetworkPolicy::Allowlist {
                hosts: vec!["crates.example".to_owned()]
            }
        );
        assert_eq!(r.env()[0].0, "CARGO_REGISTRIES_MY_REG_INDEX");
    }

    #[test]
    fn bad_names_and_urls_are_refused() {
        assert!(Registry::new("Bad Name", "sparse+https://h/").is_err());
        assert!(Registry::new("r", "https://h/index/").is_err());
        assert!(Registry::new("r", "sparse+http://h/").is_err());
        assert!(Registry::new("r", "sparse+https://user:pw@h/").is_err());
        assert!(Registry::new("r", "sparse+https:///x").is_err());
    }
}
