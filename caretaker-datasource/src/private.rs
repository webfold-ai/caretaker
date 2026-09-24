//! Private Cargo registry datasource (Phase 1 skeleton, feature-gated).

use async_trait::async_trait;
use tracing::instrument;

use crate::{Datasource, DatasourceError, DatasourceResult, LookupKey, VersionEntry, VersionSet};

#[derive(Debug, Default, Clone)]
pub struct PrivateCargoDatasource;

impl PrivateCargoDatasource {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Datasource for PrivateCargoDatasource {
    fn name(&self) -> &'static str {
        "private-cargo"
    }

    #[instrument(skip(self))]
    async fn lookup(&self, key: &LookupKey) -> DatasourceResult<VersionSet> {
        let (registry, name) = match key {
            LookupKey::PrivateCargoCrate { registry, name, .. } => (registry.clone(), name.clone()),
            _ => return Err(DatasourceError::Unsupported),
        };
        // Phase 1 skeleton; Phase 2 wires the registry's auth + sparse
        // index. Per-repo credentials are resolved through the secret
        // store at call time, never stored in this datasource.
        Ok(VersionSet {
            name: format!("{registry}::{name}"),
            versions: Vec::<VersionEntry>::new(),
            advisories: Vec::new(),
        })
    }
}
