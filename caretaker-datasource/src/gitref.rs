//! Git-tag datasource. Resolves the latest matching tag on a remote
//! repository.

use async_trait::async_trait;
use tracing::instrument;

use crate::{Datasource, DatasourceError, DatasourceResult, LookupKey, VersionEntry, VersionSet};

#[derive(Debug, Default, Clone)]
pub struct GitRefDatasource;

impl GitRefDatasource {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Datasource for GitRefDatasource {
    fn name(&self) -> &'static str {
        "git-tag"
    }

    #[instrument(skip(self))]
    async fn lookup(&self, key: &LookupKey) -> DatasourceResult<VersionSet> {
        let clone_url = match key {
            LookupKey::GitTag { clone_url, .. } => clone_url.clone(),
            _ => return Err(DatasourceError::Unsupported),
        };
        // Phase 1 returns the empty set; Phase 2 issues
        //     git ls-remote --tags <clone_url>
        // and filters by `pattern`.
        Ok(VersionSet {
            name: clone_url,
            versions: Vec::<VersionEntry>::new(),
            advisories: Vec::new(),
        })
    }
}
