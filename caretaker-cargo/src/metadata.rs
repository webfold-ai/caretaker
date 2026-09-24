//! `cargo metadata --locked --format-version 1` parser — produces a
//! normalised dependency graph used by the planner to classify direct
//! vs transitive, runtime vs dev, role, etc.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::version::SemVer;
use crate::{CargoError, CargoResult};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
    pub workspace_members: Vec<String>,
    pub workspace_default_members: Vec<String>,
    pub packages: Vec<Package>,
    pub resolve_nodes: Vec<ResolveNode>,
    pub target_directory: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: SemVer,
    pub manifest_path: String,
    pub source: Option<String>,
    pub dependencies: Vec<PackageDep>,
    pub features: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackageDep {
    pub name: String,
    pub source: String,
    pub req: String,
    pub kind: String,
    pub optional: bool,
    pub uses_default_features: bool,
    pub features: Vec<String>,
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolveNode {
    pub id: String,
    pub dependencies: Vec<u32>,
}

/// The normalised graph the planner reads. Filters out target-only
/// transitive edges from "release-relevant" queries by default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DependencyGraph {
    pub members: Vec<String>,
    pub nodes: BTreeMap<String, GraphNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    pub name: String,
    pub version: SemVer,
    pub kind: DependencyKind,
    pub edges: Vec<GraphEdge>,
}

/// A typed alias for `DependencyKind` — the planner uses `GraphDepKind`
/// to disambiguate from `caretaker_planner::DependencyKind`. The two
/// enums model slightly different concepts (graph kind vs planner role).
pub type GraphDepKind = DependencyKind;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    Normal,
    Build,
    Development,
}

impl DependencyKind {
    pub fn from_metadata(s: &str) -> Self {
        match s {
            "build" => Self::Build,
            "development" => Self::Development,
            _ => Self::Normal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub to: String,
    pub to_name: String,
    pub kind: DependencyKind,
    pub target: Option<String>,
}

/// Backward-compatible alias: the previous `DependencyEdge` name lives
/// on as `GraphEdge`.
pub type DependencyEdge = GraphEdge;

/// Run `cargo metadata --locked --offline --format-version 1` from inside
/// a worktree. The plist is JSON; parse it into `Metadata`.
pub async fn fetch(runner: &crate::runner::CargoRunner, workdir: &Path) -> CargoResult<Metadata> {
    let output = runner.metadata(workdir).await?;
    serde_json::from_str(&output.stdout).map_err(|e| CargoError::ManifestParse(format!("metadata json: {e}")))
}

/// Reduce the full `Metadata` to the planner's preferred shape: members
/// + their direct + transitive dependency edges, classified by kind.
pub fn reduce_to_graph(meta: &Metadata) -> DependencyGraph {
    use std::collections::BTreeSet;
    let member_names: BTreeSet<String> = meta.workspace_members.iter().cloned().collect();
    let _ = member_names;
    let mut nodes = BTreeMap::new();

    for pkg in &meta.packages {
        let kind = classify_from_source(pkg.source.as_deref());
        nodes.insert(
            format!("{}@{}", pkg.name, pkg.version),
            GraphNode {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                kind,
                edges: Vec::new(),
            },
        );
    }

    for pkg in &meta.packages {
        let from_id = format!("{}@{}", pkg.name, pkg.version);
        for dep in &pkg.dependencies {
            let Some(target) = meta.packages.iter().find(|p| p.name == dep.name) else {
                continue;
            };
            let to_id = format!("{}@{}", target.name, target.version);
            if let Some(node) = nodes.get_mut(&from_id) {
                node.edges.push(GraphEdge {
                    to: to_id.clone(),
                    to_name: target.name.clone(),
                    kind: DependencyKind::from_metadata(&dep.kind),
                    target: dep.target.clone(),
                });
            }
        }
    }

    DependencyGraph {
        members: meta.workspace_members.clone(),
        nodes,
    }
}

fn classify_from_source(_source: Option<&str>) -> DependencyKind {
    DependencyKind::Normal
}
