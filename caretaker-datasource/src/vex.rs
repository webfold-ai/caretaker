//! VEX (Vulnerability Exploitability eXchange) documents: parse, validate the product PURL,
//! index statements by package and version, and fetch feeds read-only.
//!
//! The mechanism follows `aquasecurity/vexhub-crawler` (Apache-2.0): a list of package PURLs,
//! the documents a package publishes in its `.vex/` directory (`*.csaf.json`, `*.openvex.json`,
//! `*.vex.json`), validation that a document's product PURL equals the registered PURL, and a
//! store keyed by PURL. This is a Rust reimplementation; no upstream code is copied. See the
//! repository `NOTICE`.
//!
//! # What is read-only, structurally
//!
//! [`VexFeed`] fetches over HTTPS only, from an origin pinned in an allow-list at construction,
//! never follows a redirect (a redirect would escape the allow-list), and writes nothing. The
//! document store ([`VexStore`]) is a local directory the caller names: no other path is
//! touched.
//!
//! # What is not verified
//!
//! Nothing cryptographic. A CSAF VEX document may carry a signature and an OpenVEX one has
//! none; this port checks neither. A statement is trusted because it was fetched over HTTPS
//! from an origin pinned in [`VexTrust`], and for no other reason - so the allow-list is the
//! whole trust model, at load and again at decision time.
//!
//! # Statement identity
//!
//! A statement applies to a product only when the whole product PURL matches - type,
//! namespace, name, version, qualifiers and subpath. A VEX for another version of the same
//! crate is not that crate's VEX. The document's advisory id must match too, by the id or one
//! of its aliases (a VEX names `CVE-…`; an advisory is often `RUSTSEC-…` with the CVE as an
//! alias).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;

use futures::StreamExt as _;

/// A fetched VEX document is small; anything larger is refused rather than buffered.
pub const MAX_DOCUMENT_BYTES: usize = 4 * 1024 * 1024;

/// How long one feed fetch may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// The `retrieved_at` recorded for documents read from a local store, where no fetch happened.
pub const LOCAL_RETRIEVED_AT: &str = "local";

/// The provenance index a store directory may carry: `index.json`, one entry per document file.
pub const VEX_STORE_INDEX: &str = "index.json";

#[derive(Debug, thiserror::Error)]
pub enum VexError {
    #[error("invalid purl: {0}")]
    Purl(String),

    #[error("invalid VEX document: {0}")]
    Document(String),

    #[error("feed origin not allowed: {0} (allowed: {1})")]
    OriginNotAllowed(String, String),

    #[error("document {document} is from an untrusted origin: {reason}")]
    UntrustedDocument { document: String, reason: String },

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("transport: {0}")]
    Transport(#[from] reqwest::Error),

    #[error("yaml: {0}")]
    Yaml(#[from] serde_norway::Error),
}

pub type VexResult<T> = std::result::Result<T, VexError>;

// ---------------------------------------------------------------------------------------------
// PURL
// ---------------------------------------------------------------------------------------------

/// A package URL (`pkg:type/namespace/name@version?qualifiers#subpath`), the product identity a
/// VEX statement names.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Purl {
    /// The package type, lowercased (`cargo`, `npm`, `oci`, ...).
    pub purl_type: String,
    /// The namespace, empty when the purl has none.
    pub namespace: String,
    pub name: String,
    pub version: Option<String>,
    pub qualifiers: BTreeMap<String, String>,
    pub subpath: Option<String>,
}

impl Purl {
    /// Parse and normalise a purl. The type is lowercased and the qualifier keys are; every
    /// other component keeps the case the document states (the purl spec's per-ecosystem rules).
    ///
    /// # Errors
    /// A human-readable reason when the string is not a `pkg:` URL or a component does not decode.
    pub fn parse(input: &str) -> VexResult<Self> {
        let rest = input
            .strip_prefix("pkg:")
            .ok_or_else(|| VexError::Purl(format!("{input:?} does not start with `pkg:`")))?;
        let (rest, subpath) = match rest.split_once('#') {
            Some((before, sub)) => (before, Some(percent_decode(sub)?)),
            None => (rest, None),
        };
        let (path, query) = match rest.split_once('?') {
            Some((before, q)) => (before, Some(q)),
            None => (rest, None),
        };
        let (path, version) = match path.rsplit_once('@') {
            Some((before, v)) => (before, Some(percent_decode(v)?)),
            None => (path, None),
        };
        let segments: Vec<&str> = path.split('/').collect();
        if segments.len() < 2 {
            return Err(VexError::Purl(format!("{input:?} has no `type/name` path")));
        }
        let purl_type = percent_decode(segments[0])?.to_ascii_lowercase();
        if purl_type.is_empty() {
            return Err(VexError::Purl(format!("{input:?} has an empty type")));
        }
        let name = percent_decode(segments[segments.len() - 1])?;
        if name.is_empty() {
            return Err(VexError::Purl(format!("{input:?} has an empty name")));
        }
        let namespace = segments[1..segments.len() - 1]
            .iter()
            .map(|s| percent_decode(s))
            .collect::<VexResult<Vec<_>>>()?
            .join("/");
        let mut qualifiers = BTreeMap::new();
        if let Some(query) = query {
            for pair in query.split('&').filter(|p| !p.is_empty()) {
                let (key, value) = pair.split_once('=').ok_or_else(|| {
                    VexError::Purl(format!("{input:?}: qualifier {pair:?} is not key=value"))
                })?;
                qualifiers.insert(percent_decode(key)?.to_ascii_lowercase(), percent_decode(value)?);
            }
        }
        Ok(Self {
            purl_type,
            namespace,
            name,
            version,
            qualifiers,
            subpath,
        })
    }

    /// The purl of a Cargo package at one version.
    #[must_use]
    pub fn cargo(name: &str, version: &str) -> Self {
        Self {
            purl_type: "cargo".to_owned(),
            namespace: String::new(),
            name: name.to_owned(),
            version: Some(version.to_owned()),
            qualifiers: BTreeMap::new(),
            subpath: None,
        }
    }

    /// The version, or `""` when the purl states none.
    #[must_use]
    pub fn version_or_empty(&self) -> &str {
        self.version.as_deref().unwrap_or("")
    }
}

impl fmt::Display for Purl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pkg:{}", self.purl_type)?;
        if !self.namespace.is_empty() {
            write!(f, "/{}", self.namespace)?;
        }
        write!(f, "/{}", self.name)?;
        if let Some(version) = &self.version {
            write!(f, "@{version}")?;
        }
        if !self.qualifiers.is_empty() {
            let pairs: Vec<String> = self.qualifiers.iter().map(|(k, v)| format!("{k}={v}")).collect();
            write!(f, "?{}", pairs.join("&"))?;
        }
        if let Some(subpath) = &self.subpath {
            write!(f, "#{subpath}")?;
        }
        Ok(())
    }
}

/// Decode `%XX` escapes. Every other byte is kept as written (the purl spec does not treat `+`
/// as a space).
fn percent_decode(input: &str) -> VexResult<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = input
                .get(i + 1..i + 3)
                .ok_or_else(|| VexError::Purl(format!("{input:?}: truncated percent escape")))?;
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| VexError::Purl(format!("{input:?}: bad percent escape %{hex}")))?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| VexError::Purl(format!("{input:?}: not utf-8 after decoding")))
}

// ---------------------------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------------------------

/// The exploitability status a VEX statement assigns to one product.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    /// The product is not affected by the vulnerability.
    NotAffected,
    /// The product is affected.
    Affected,
    /// The product was affected and the vulnerability is fixed at this version.
    Fixed,
    /// The supplier has not decided yet.
    UnderInvestigation,
}

impl VexStatus {
    /// Parse the OpenVEX/CSAF status name.
    ///
    /// # Errors
    /// The name is not one of the four statuses.
    pub fn parse(name: &str) -> VexResult<Self> {
        match name {
            "not_affected" => Ok(Self::NotAffected),
            "affected" => Ok(Self::Affected),
            "fixed" => Ok(Self::Fixed),
            "under_investigation" => Ok(Self::UnderInvestigation),
            other => Err(VexError::Document(format!(
                "unknown VEX status {other:?}; expected not_affected, affected, fixed or under_investigation"
            ))),
        }
    }

    /// The status name as the documents spell it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAffected => "not_affected",
            Self::Affected => "affected",
            Self::Fixed => "fixed",
            Self::UnderInvestigation => "under_investigation",
        }
    }

    /// Does this status clear an advisory? Only a claim that the product is not (or no longer)
    /// affected does: `affected` and `under_investigation` leave the advisory standing.
    #[must_use]
    pub fn clears_advisory(self) -> bool {
        matches!(self, Self::NotAffected | Self::Fixed)
    }
}

impl fmt::Display for VexStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One normalised VEX statement: this vulnerability, this product, this status, and where the
/// claim came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexStatement {
    /// The product PURL, normalised (version/qualifiers/subpath as the document states them).
    pub purl: String,
    /// The vulnerability the statement is about, e.g. `CVE-2026-0001` or `GHSA-…`.
    pub vulnerability: String,
    pub status: VexStatus,
    pub justification: Option<String>,
    /// The document's own id (OpenVEX `@id`, CSAF `tracking.id`).
    pub document_id: String,
    /// sha256 of the source document, hex.
    pub document_digest: String,
    /// Where the document was fetched from.
    pub source_url: String,
    /// When it was fetched (RFC 3339), or [`LOCAL_RETRIEVED_AT`] for a local store.
    pub retrieved_at: String,
}

impl VexStatement {
    /// The parsed product PURL.
    ///
    /// # Errors
    /// The stored string is not a purl (it was validated on construction; this is defensive).
    pub fn product(&self) -> VexResult<Purl> {
        Purl::parse(&self.purl)
    }
}

/// The document format a VEX file is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexFormat {
    OpenVex,
    CsafVex,
}

/// A parsed VEX document and the provenance of the parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexDocument {
    pub id: String,
    pub format: VexFormat,
    pub source_url: String,
    pub retrieved_at: String,
    /// sha256 of the raw document, hex.
    pub digest: String,
    pub statements: Vec<VexStatement>,
}

impl VexDocument {
    /// Parse a VEX document. The format is recognised from the document's own shape: an
    /// OpenVEX document has `statements`, a CSAF document has `document`/`product_tree`.
    ///
    /// # Errors
    /// A human-readable reason when the JSON is malformed, the format is not recognised, or a
    /// status / product PURL cannot be parsed.
    pub fn from_json(raw: &str, source_url: &str, retrieved_at: &str) -> VexResult<Self> {
        let value: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| VexError::Document(format!("{source_url}: not JSON: {e}")))?;
        let digest = hex_sha256(raw.as_bytes());
        if value.get("statements").is_some() {
            parse_openvex(&value, source_url, retrieved_at, digest)
        } else if value.get("document").is_some() || value.get("product_tree").is_some() {
            parse_csaf(&value, source_url, retrieved_at, digest)
        } else {
            Err(VexError::Document(format!(
                "{source_url}: neither an OpenVEX (`statements`) nor a CSAF (`document`/`product_tree`) document"
            )))
        }
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn string_at(value: &serde_json::Value, key: &str) -> Option<String> {
    value.get(key).and_then(|v| v.as_str()).map(str::to_owned)
}

/// The vulnerability id of an OpenVEX statement: a string, or an object with `name`/`@id`.
fn openvex_vulnerability(value: &serde_json::Value) -> Option<String> {
    match value.get("vulnerability") {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(v) => string_at(v, "name").or_else(|| string_at(v, "@id")),
        None => None,
    }
}

fn parse_openvex(
    value: &serde_json::Value,
    source_url: &str,
    retrieved_at: &str,
    digest: String,
) -> VexResult<VexDocument> {
    let id = string_at(value, "@id")
        .or_else(|| string_at(value, "id"))
        .unwrap_or_else(|| format!("openvex:{}", &digest[..16]));
    let statements = value
        .get("statements")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VexError::Document(format!("{source_url}: `statements` is not an array")))?;
    let mut out = Vec::new();
    for (i, statement) in statements.iter().enumerate() {
        let vulnerability = openvex_vulnerability(statement)
            .ok_or_else(|| VexError::Document(format!("{source_url}: statement {i} has no vulnerability")))?;
        let status = VexStatus::parse(
            &string_at(statement, "status")
                .ok_or_else(|| VexError::Document(format!("{source_url}: statement {i} has no status")))?,
        )?;
        let justification =
            string_at(statement, "justification").or_else(|| string_at(statement, "impact_statement"));
        let products = statement
            .get("products")
            .and_then(|v| v.as_array())
            .ok_or_else(|| VexError::Document(format!("{source_url}: statement {i} has no products")))?;
        for product in products {
            let raw = string_at(product, "@id").ok_or_else(|| {
                VexError::Document(format!("{source_url}: statement {i} product has no @id"))
            })?;
            let purl = Purl::parse(&raw)?;
            out.push(VexStatement {
                purl: purl.to_string(),
                vulnerability: vulnerability.clone(),
                status,
                justification: justification.clone(),
                document_id: id.clone(),
                document_digest: digest.clone(),
                source_url: source_url.to_owned(),
                retrieved_at: retrieved_at.to_owned(),
            });
        }
    }
    Ok(VexDocument {
        id,
        format: VexFormat::OpenVex,
        source_url: source_url.to_owned(),
        retrieved_at: retrieved_at.to_owned(),
        digest,
        statements: out,
    })
}

/// Collect `product_id -> product PURL` from a CSAF product tree, recursively.
fn csaf_products(value: &serde_json::Value, out: &mut BTreeMap<String, String>) {
    let collect_node = |node: &serde_json::Value, out: &mut BTreeMap<String, String>| {
        if let Some(product) = node.get("product") {
            let id = string_at(product, "product_id");
            let purl = product
                .get("product_identification_helper")
                .and_then(|h| h.get("purl"))
                .and_then(|p| p.as_str())
                .map(str::to_owned);
            if let (Some(id), Some(purl)) = (id, purl) {
                out.insert(id, purl);
            }
        }
        if let Some(id) = string_at(node, "product_id") {
            if let Some(purl) = node
                .get("product_identification_helper")
                .and_then(|h| h.get("purl"))
                .and_then(|p| p.as_str())
            {
                out.insert(id, purl.to_owned());
            }
        }
    };
    collect_node(value, out);
    if let Some(branches) = value.get("branches").and_then(|b| b.as_array()) {
        for branch in branches {
            csaf_products(branch, out);
        }
    }
    if let Some(products) = value.get("full_product_names").and_then(|p| p.as_array()) {
        for product in products {
            collect_node(product, out);
        }
    }
    if let Some(relationships) = value.get("relationships").and_then(|r| r.as_array()) {
        for relationship in relationships {
            collect_node(relationship, out);
        }
    }
}

/// Map one CSAF `product_status` key to our status. The four done-means classes are exact; the
/// first/last forms keep CSAF's meaning without inventing a fifth status.
fn csaf_status(key: &str) -> Option<VexStatus> {
    match key {
        "known_affected" | "last_affected" => Some(VexStatus::Affected),
        "known_not_affected" => Some(VexStatus::NotAffected),
        "fixed" | "first_fixed" => Some(VexStatus::Fixed),
        "under_investigation" => Some(VexStatus::UnderInvestigation),
        "first_affected" => Some(VexStatus::Affected),
        _ => None,
    }
}

fn parse_csaf(
    value: &serde_json::Value,
    source_url: &str,
    retrieved_at: &str,
    digest: String,
) -> VexResult<VexDocument> {
    let document = value
        .get("document")
        .ok_or_else(|| VexError::Document(format!("{source_url}: CSAF has no `document`")))?;
    let id = document
        .get("tracking")
        .and_then(|t| t.get("id"))
        .and_then(|i| i.as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("csaf:{}", &digest[..16]));
    let mut products = BTreeMap::new();
    if let Some(tree) = value.get("product_tree") {
        csaf_products(tree, &mut products);
    }
    let vulnerabilities = value
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VexError::Document(format!("{source_url}: CSAF has no `vulnerabilities`")))?;
    let mut out = Vec::new();
    for (i, vulnerability) in vulnerabilities.iter().enumerate() {
        let vuln_id = string_at(vulnerability, "cve")
            .or_else(|| {
                vulnerability
                    .get("ids")
                    .and_then(|v| v.as_array())
                    .and_then(|ids| ids.iter().find_map(|entry| string_at(entry, "text")))
            })
            .ok_or_else(|| VexError::Document(format!("{source_url}: vulnerability {i} has no cve/ids")))?;
        let statuses = vulnerability.get("product_status").ok_or_else(|| {
            VexError::Document(format!("{source_url}: vulnerability {i} has no product_status"))
        })?;
        let threats = vulnerability
            .get("threats")
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();
        let flags = vulnerability
            .get("flags")
            .and_then(|f| f.as_array())
            .cloned()
            .unwrap_or_default();
        let statuses = statuses
            .as_object()
            .ok_or_else(|| VexError::Document(format!("{source_url}: product_status is not an object")))?;
        for (key, ids) in statuses {
            let Some(status) = csaf_status(key) else { continue };
            let ids = ids.as_array().ok_or_else(|| {
                VexError::Document(format!("{source_url}: product_status.{key} is not an array"))
            })?;
            for product_id in ids.iter().filter_map(|i| i.as_str()) {
                let Some(raw) = products.get(product_id) else {
                    // A product without a PURL cannot be joined to a package; it is not a
                    // statement about a purl-identified product.
                    continue;
                };
                let purl = Purl::parse(raw)?;
                let justification = threats
                    .iter()
                    .filter(|t| {
                        string_at(t, "category").as_deref() == Some("impact")
                            && t.get("product_ids")
                                .and_then(|p| p.as_array())
                                .is_some_and(|p| p.iter().any(|x| x.as_str() == Some(product_id)))
                    })
                    .find_map(|t| string_at(t, "details"))
                    .or_else(|| {
                        flags
                            .iter()
                            .filter(|f| {
                                f.get("product_ids")
                                    .and_then(|p| p.as_array())
                                    .is_some_and(|p| p.iter().any(|x| x.as_str() == Some(product_id)))
                            })
                            .find_map(|f| string_at(f, "label"))
                    });
                out.push(VexStatement {
                    purl: purl.to_string(),
                    vulnerability: vuln_id.clone(),
                    status,
                    justification,
                    document_id: id.clone(),
                    document_digest: digest.clone(),
                    source_url: source_url.to_owned(),
                    retrieved_at: retrieved_at.to_owned(),
                });
            }
        }
    }
    Ok(VexDocument {
        id,
        format: VexFormat::CsafVex,
        source_url: source_url.to_owned(),
        retrieved_at: retrieved_at.to_owned(),
        digest,
        statements: out,
    })
}

// ---------------------------------------------------------------------------------------------
// The store and the join
// ---------------------------------------------------------------------------------------------

/// What the store says about one product and one vulnerability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexResolution<'a> {
    /// No statement names this product and vulnerability.
    None,
    /// A statement says the product is not affected (or fixed).
    Cleared(&'a VexStatement),
    /// A statement says the product is affected or still under investigation: the advisory
    /// stands.
    NotCleared(&'a VexStatement),
}

impl<'a> VexResolution<'a> {
    /// The statement behind the resolution, whichever it is.
    #[must_use]
    pub fn statement(self) -> Option<&'a VexStatement> {
        match self {
            Self::None => None,
            Self::Cleared(s) | Self::NotCleared(s) => Some(s),
        }
    }
}

/// The provenance of one document in a local store: where it was fetched from and when.
///
/// A store file alone cannot say which feed a statement came from. The crawler records it in
/// `index.json` beside the documents, so the gate's Evidence row can name the feed. A document
/// with no index entry is recorded honestly as a local file ([`LOCAL_RETRIEVED_AT`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexStoreEntry {
    /// The document's file name in the store directory.
    pub file: String,
    /// Where it was fetched from.
    pub source_url: String,
    /// When, in RFC 3339. Optional: a vendored fixture may have no fetch time.
    #[serde(default)]
    pub retrieved_at: Option<String>,
}

/// `index.json`: the provenance of every document in a store directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexStoreIndex {
    #[serde(default)]
    pub documents: Vec<VexStoreEntry>,
}

impl VexStoreIndex {
    /// Read the index from a store directory; a directory without one is empty provenance.
    ///
    /// # Errors
    /// The index cannot be read or parsed.
    pub fn load(dir: &Path) -> VexResult<Self> {
        let path = dir.join(VEX_STORE_INDEX);
        if !path.exists() {
            return Ok(Self::default());
        }
        serde_json::from_str(&std::fs::read_to_string(&path)?)
            .map_err(|e| VexError::Document(format!("{}: {e}", path.display())))
    }

    /// The provenance recorded for one file name.
    #[must_use]
    pub fn entry(&self, file: &str) -> Option<&VexStoreEntry> {
        self.documents.iter().find(|entry| entry.file == file)
    }
}
/// Every statement read from one local VEX directory, indexed for the product join.
#[derive(Debug, Default, Clone)]
pub struct VexStore {
    statements: Vec<VexStatement>,
}

impl VexStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Read every `*.json` document under `dir` (sorted by path, so the store is deterministic)
    /// whose recorded origin is trusted. A directory that does not exist is an empty store: no
    /// VEX source means no clearing statement, and the advisory stands. A document that cannot
    /// be parsed, or whose `index.json` source URL is not an origin pinned in `trust`, is an
    /// error naming the document - a silently dropped or silently trusted statement would be a
    /// silent policy change.
    ///
    /// # Errors
    /// An unreadable file, a document that is not valid OpenVEX/CSAF, or a document from an
    /// origin the trust anchor does not name.
    pub fn load_dir(dir: &Path, trust: &VexTrust) -> VexResult<Self> {
        let mut store = Self::new();
        if !dir.exists() {
            return Ok(store);
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .filter(|path| path.file_name().is_some_and(|name| name != VEX_STORE_INDEX))
            .collect();
        files.sort();
        let index = VexStoreIndex::load(dir)?;
        for file in files {
            let raw = std::fs::read_to_string(&file)?;
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let (source, retrieved_at) = match index.entry(&name) {
                Some(entry) => (
                    entry.source_url.clone(),
                    entry
                        .retrieved_at
                        .clone()
                        .unwrap_or_else(|| LOCAL_RETRIEVED_AT.to_owned()),
                ),
                None => (
                    format!("file://{}", file.display()),
                    LOCAL_RETRIEVED_AT.to_owned(),
                ),
            };
            // The trust anchor is applied at load: a document from an origin the allow-list
            // does not name never enters the store.
            let url = Url::parse(&source).map_err(|e| VexError::UntrustedDocument {
                document: name.clone(),
                reason: format!("{source}: {e}"),
            })?;
            trust.check(&url).map_err(|e| VexError::UntrustedDocument {
                document: name.clone(),
                reason: e.to_string(),
            })?;
            let document = VexDocument::from_json(&raw, &source, &retrieved_at)?;
            store.add_document(&document);
        }
        Ok(store)
    }

    pub fn add_document(&mut self, document: &VexDocument) {
        self.statements.extend(document.statements.iter().cloned());
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.statements.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.statements.len()
    }

    #[must_use]
    pub fn statements(&self) -> &[VexStatement] {
        &self.statements
    }

    /// Resolve one product and one vulnerability (by id or alias). The whole product PURL must
    /// match, so a statement for another version never applies. When statements conflict, the
    /// conservative one wins: a clearing statement does not out-vote an `affected` one.
    #[must_use]
    pub fn resolve(&self, product: &Purl, vulnerability_ids: &[&str]) -> VexResolution<'_> {
        let matches = |statement: &&VexStatement| {
            let Ok(stated) = Purl::parse(&statement.purl) else {
                return false;
            };
            stated == *product
                && vulnerability_ids
                    .iter()
                    .any(|id| statement.vulnerability.eq_ignore_ascii_case(id))
        };
        let mut found = self.statements.iter().filter(matches).peekable();
        let Some(first) = found.next() else {
            return VexResolution::None;
        };
        let mut clearing = first.status.clears_advisory().then_some(first);
        let mut not_clearing = (!first.status.clears_advisory()).then_some(first);
        for statement in found {
            if statement.status.clears_advisory() {
                clearing.get_or_insert(statement);
            } else {
                not_clearing.get_or_insert(statement);
            }
        }
        match (clearing, not_clearing) {
            (_, Some(statement)) => VexResolution::NotCleared(statement),
            (Some(statement), None) => VexResolution::Cleared(statement),
            (None, None) => VexResolution::None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Feeds
// ---------------------------------------------------------------------------------------------

/// The origin of `url`: scheme, host and explicit port only.
fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// The pinned origin allow-list: the one trust anchor of the VEX path.
///
/// Nothing in a VEX document is verified cryptographically (see the module docs). A statement
/// is trusted because it came from an origin pinned here over HTTPS. The same anchor is
/// applied when a store is loaded and again when a statement is decided, so neither a
/// tampered store nor a document that slipped past the loader can clear an advisory on its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VexTrust {
    origins: Vec<String>,
}

impl VexTrust {
    /// Build the allow-list from origins (`https://host[:port]`). A list entry may carry a
    /// path; only its origin is kept.
    ///
    /// # Errors
    /// An entry that is not a URL or not HTTPS.
    pub fn new(origins: &[&str]) -> VexResult<Self> {
        let mut trusted = Vec::new();
        for origin in origins {
            let url = Url::parse(origin)
                .map_err(|e| VexError::OriginNotAllowed((*origin).to_owned(), e.to_string()))?;
            if url.scheme() != "https" {
                return Err(VexError::OriginNotAllowed(
                    (*origin).to_owned(),
                    "an allowed origin must be https".to_owned(),
                ));
            }
            trusted.push(origin_of(&url));
        }
        Ok(Self { origins: trusted })
    }

    /// The pinned origins, normalised.
    #[must_use]
    pub fn origins(&self) -> &[String] {
        &self.origins
    }

    /// Is nothing pinned? An empty anchor trusts no document at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }

    /// Would a document fetched from `url` be trusted?
    #[must_use]
    pub fn allows(&self, url: &Url) -> bool {
        self.check(url).is_ok()
    }

    /// Check a URL against the allow-list.
    ///
    /// # Errors
    /// Not HTTPS, carries credentials, or its origin is not pinned.
    pub fn check(&self, url: &Url) -> VexResult<()> {
        if url.scheme() != "https" {
            return Err(VexError::OriginNotAllowed(
                url.to_string(),
                "the feed is read over https only".to_owned(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(VexError::OriginNotAllowed(
                url.to_string(),
                "a feed URL carries no credentials".to_owned(),
            ));
        }
        let origin = origin_of(url);
        if self.origins.contains(&origin) {
            Ok(())
        } else {
            Err(VexError::OriginNotAllowed(origin, self.origins.join(", ")))
        }
    }
}

/// A read-only VEX feed client: HTTPS only, and only to the origins pinned at construction.
#[derive(Debug, Clone)]
pub struct VexFeed {
    client: reqwest::Client,
    trust: VexTrust,
}

impl VexFeed {
    /// Build a feed client from a pinned allow-list of origins.
    ///
    /// # Errors
    /// An entry that is not a URL or not HTTPS, or the HTTP client cannot be built.
    pub fn new(origins: &[&str]) -> VexResult<Self> {
        let trust = VexTrust::new(origins)?;
        let client = reqwest::Client::builder()
            .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
            // A redirect would leave the allow-list.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .build()?;
        Ok(Self { client, trust })
    }

    /// The pinned origins, normalised.
    #[must_use]
    pub fn allowed_origins(&self) -> &[String] {
        self.trust.origins()
    }

    /// The trust anchor this feed enforces.
    #[must_use]
    pub fn trust(&self) -> &VexTrust {
        &self.trust
    }

    /// Check a URL against the allow-list before any request is made.
    ///
    /// # Errors
    /// As [`VexTrust::check`].
    pub fn origin_allowed(&self, url: &Url) -> VexResult<()> {
        self.trust.check(url)
    }

    /// Fetch one document body. Refuses an unpinned origin before the request; never follows a
    /// redirect. The body is streamed and stopped at [`MAX_DOCUMENT_BYTES`], and an announced
    /// length over the limit is refused before any body is buffered.
    ///
    /// # Errors
    /// The origin is not allowed, the request fails, the response is not 2xx, is too large, or
    /// is not UTF-8.
    pub async fn fetch(&self, url: &Url) -> VexResult<String> {
        self.trust.check(url)?;
        let response = self.client.get(url.clone()).send().await?;
        if !response.status().is_success() {
            return Err(VexError::Document(format!(
                "{url} returned HTTP {}",
                response.status()
            )));
        }
        if let Some(length) = response.content_length() {
            if length > MAX_DOCUMENT_BYTES as u64 {
                return Err(VexError::Document(format!(
                    "{url} announces {length} bytes; the limit is {MAX_DOCUMENT_BYTES}"
                )));
            }
        }
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
                return Err(VexError::Document(format!(
                    "{url} exceeds the {MAX_DOCUMENT_BYTES}-byte limit; the read stopped"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        String::from_utf8(body).map_err(|e| VexError::Document(format!("{url}: not UTF-8: {e}")))
    }

    /// Fetch and parse one VEX document.
    ///
    /// # Errors
    /// As [`Self::fetch`], plus a document that does not parse.
    pub async fn fetch_document(&self, url: &Url, retrieved_at: &str) -> VexResult<VexDocument> {
        let raw = self.fetch(url).await?;
        VexDocument::from_json(&raw, url.as_str(), retrieved_at)
    }
}

// ---------------------------------------------------------------------------------------------
// The crawl configuration and per-ecosystem source resolution
// ---------------------------------------------------------------------------------------------

/// `crawler.yaml`: the products whose `.vex/` directories are crawled and the feed origins the
/// crawl may read. (The upstream reads a PURL list; the origin list is the allow-list this port
/// adds so the crawl cannot read an arbitrary host.)
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlerConfig {
    #[serde(default)]
    pub purls: Vec<String>,
    #[serde(default)]
    pub feeds: Vec<String>,
}

impl CrawlerConfig {
    /// Parse the YAML.
    ///
    /// # Errors
    /// The text is not valid YAML for the shape.
    pub fn parse(text: &str) -> VexResult<Self> {
        Ok(serde_norway::from_str(text)?)
    }

    /// Read `crawler.yaml` from disk.
    ///
    /// # Errors
    /// The file cannot be read or parsed.
    pub fn load(path: &Path) -> VexResult<Self> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    /// The configured products, parsed and normalised.
    ///
    /// # Errors
    /// One entry is not a purl.
    pub fn products(&self) -> VexResult<Vec<Purl>> {
        self.purls.iter().map(|p| Purl::parse(p)).collect()
    }
}

/// Where a package's VEX documents live, per ecosystem. The upstream resolves a source
/// repository from the registry for npm, Go, PyPI, Cargo, Maven and OCI; this port implements
/// the one ecosystem the dependency gate joins on (Cargo) and returns `None` for the rest
/// rather than guessing a repository.
pub trait SourceResolver: Send + Sync {
    /// The purl type this resolver answers for.
    fn ecosystem(&self) -> &'static str;
    /// The registry metadata URL for `product`, if this resolver can name it.
    fn resolve(&self, product: &Purl) -> Option<Url>;
}

/// Cargo: the crates.io API record, which carries the repository URL.
#[derive(Debug, Default, Clone, Copy)]
pub struct CargoSourceResolver;

impl SourceResolver for CargoSourceResolver {
    fn ecosystem(&self) -> &'static str {
        "cargo"
    }

    fn resolve(&self, product: &Purl) -> Option<Url> {
        if product.purl_type != "cargo" {
            return None;
        }
        Url::parse(&format!("https://crates.io/api/v1/crates/{}", product.name)).ok()
    }
}

/// The `.vex/` directory under a repository URL (the upstream's document location).
#[must_use]
pub fn vex_directory(repository: &Url) -> Option<Url> {
    let mut url = repository.clone();
    let path = format!("{}/.vex/", url.path().trim_end_matches('/'));
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    Some(url)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn purl_round_trips_and_normalises() {
        let purl = Purl::parse("pkg:cargo/serde@1.0.219").unwrap();
        assert_eq!(purl.purl_type, "cargo");
        assert_eq!(purl.name, "serde");
        assert_eq!(purl.version.as_deref(), Some("1.0.219"));
        assert_eq!(purl.to_string(), "pkg:cargo/serde@1.0.219");

        let scoped = Purl::parse("pkg:NPM/%40scope/name@1.0.0?ARCH=x64#src").unwrap();
        assert_eq!(scoped.purl_type, "npm");
        assert_eq!(scoped.namespace, "@scope");
        assert_eq!(scoped.name, "name");
        assert_eq!(scoped.qualifiers.get("arch").map(String::as_str), Some("x64"));
        assert_eq!(scoped.subpath.as_deref(), Some("src"));
    }

    #[test]
    fn a_purl_without_a_scheme_is_refused() {
        assert!(Purl::parse("cargo/serde@1.0.0").is_err());
        assert!(Purl::parse("pkg:cargo").is_err());
    }

    #[test]
    fn a_status_clears_only_when_it_says_not_affected_or_fixed() {
        assert!(VexStatus::NotAffected.clears_advisory());
        assert!(VexStatus::Fixed.clears_advisory());
        assert!(!VexStatus::Affected.clears_advisory());
        assert!(!VexStatus::UnderInvestigation.clears_advisory());
    }

    #[test]
    fn the_origin_allow_list_is_exact() {
        let feed = VexFeed::new(&["https://vex.example", "https://api.github.com/"]).unwrap();
        let allowed = Url::parse("https://vex.example/.vex/a.json").unwrap();
        assert!(feed.origin_allowed(&allowed).is_ok());
        let same_origin_other_path = Url::parse("https://api.github.com/repos/x/y").unwrap();
        assert!(feed.origin_allowed(&same_origin_other_path).is_ok());
        let other = Url::parse("https://evil.example/.vex/a.json").unwrap();
        assert!(matches!(
            feed.origin_allowed(&other),
            Err(VexError::OriginNotAllowed(..))
        ));
        let plain_http = Url::parse("http://vex.example/.vex/a.json").unwrap();
        assert!(feed.origin_allowed(&plain_http).is_err());
        let port = Url::parse("https://vex.example:8443/a.json").unwrap();
        assert!(feed.origin_allowed(&port).is_err());
    }

    #[test]
    fn a_plain_http_origin_cannot_be_pinned() {
        assert!(VexFeed::new(&["http://vex.example"]).is_err());
    }

    #[test]
    fn the_cargo_resolver_names_the_crates_io_record() {
        let resolver = CargoSourceResolver;
        let purl = Purl::cargo("serde", "1.0.0");
        assert_eq!(resolver.ecosystem(), "cargo");
        assert_eq!(
            resolver.resolve(&purl).unwrap().as_str(),
            "https://crates.io/api/v1/crates/serde"
        );
        let npm = Purl::parse("pkg:npm/left-pad@1.0.0").unwrap();
        assert!(resolver.resolve(&npm).is_none());
    }
}
