//! arcbox sandbox chaos (`ARCBOX_API`, default `http://127.0.0.1:7700`).

use super::{ensure_ok, http};
use crate::{ChaosError, Result};

#[derive(Clone, Debug)]
pub struct ArcboxClient {
    pub api: String,
}

fn target(e: impl ToString) -> ChaosError {
    ChaosError::Target {
        target: "arcbox",
        detail: e.to_string(),
    }
}

impl ArcboxClient {
    pub fn from_env() -> Self {
        ArcboxClient {
            api: std::env::var("ARCBOX_API").unwrap_or_else(|_| "http://127.0.0.1:7700".into()),
        }
    }

    /// `POST {api}/v1/profiles/{profile}/reset`.
    pub async fn reset(&self, profile: &str) -> Result<()> {
        let r = http()
            .post(format!(
                "{}/v1/profiles/{profile}/reset",
                self.api.trim_end_matches('/')
            ))
            .send()
            .await
            .map_err(target)?;
        ensure_ok("arcbox", "reset", r.status(), false)
    }

    /// `POST {api}/v1/profiles/{from}/swap?to={to}`.
    pub async fn swap(&self, from: &str, to: &str) -> Result<()> {
        let r = http()
            .post(format!(
                "{}/v1/profiles/{from}/swap",
                self.api.trim_end_matches('/')
            ))
            .query(&[("to", to)])
            .send()
            .await
            .map_err(target)?;
        ensure_ok("arcbox", "swap", r.status(), false)
    }
}
