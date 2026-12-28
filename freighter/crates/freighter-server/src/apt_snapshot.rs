//! Opt-in APT snapshot reader. No upstream fetch, arbitrary URL, or trust bypass.
//! The operator publishes a dedicated immutable snapshot directory and pins its
//! manifest digest; APT clients still verify the original upstream signatures.
use axum::{Router, body::{Body, Bytes}, extract::{Path, State}, http::{HeaderMap, Method, StatusCode, Uri, header}, response::Response, routing::get};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File, io::Read, net::SocketAddr, path::{Path as FsPath, PathBuf}, sync::Arc, time::{SystemTime, UNIX_EPOCH}};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[cfg(feature = "apt-warm")]
mod warm;
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmConfig {
    pub root: PathBuf,
    pub max_cache_bytes: u64,
}

struct VerifiedBytes { bytes: Vec<u8>, _permit: OwnedSemaphorePermit }
impl AsRef<[u8]> for VerifiedBytes {
    fn as_ref(&self) -> &[u8] { &self.bytes }
}

const MAX_MANIFEST: u64 = 8 * 1024 * 1024;
const MAX_OBJECT: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = 100_000;
const MAX_CONCURRENT: usize = 4;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotConfig {
    pub root: PathBuf,
    pub manifest_sha256: String,
    #[serde(default)]
    pub warm_cache: Option<WarmConfig>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    expires_unix: u64,
    files: Vec<Entry>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    packages: Vec<Entry>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    sha256: String,
    size: u64,
}
struct Snapshot {
    root: PathBuf,
    expires_unix: u64,
    files: BTreeMap<String, Entry>,
    packages: BTreeMap<String, Entry>,
    #[cfg(feature = "apt-warm")]
    warm: Option<Arc<warm::WarmCache>>,
    permits: Arc<Semaphore>,
}
fn now() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}
fn hex_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn sha(data: &[u8]) -> String { format!("{:x}", Sha256::digest(data)) }
fn path_ok(path: &str) -> bool {
    path.len() <= 2048 && (path.starts_with("dists/") || path.starts_with("pool/")) &&
        path.split('/').all(|part| !part.is_empty() && part != "." && part != ".." &&
            part.len() <= 255 && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-~:".contains(&b)))
}
fn by_hash(path: &str) -> Option<&str> {
    path.rsplit_once("/by-hash/SHA256/").map(|(_, hash)| hash).filter(|hash| hex_hash(hash))
}
fn read_checked(root: &FsPath, relative: &str, limit: u64) -> Result<Vec<u8>, String> {
    let path = root.join(relative);
    // Snapshot directory is operator-owned and immutable at runtime. No untrusted
    // writer is admitted. Canonical equality rejects symlinked entries/parents.
    let canonical = path.canonicalize().map_err(|_| "snapshot object unavailable")?;
    if canonical != path || !canonical.starts_with(root) { return Err("nonliteral snapshot path".into()); }
    let file = File::open(&canonical).map_err(|_| "snapshot object unavailable")?;
    let metadata = file.metadata().map_err(|_| "snapshot metadata unavailable")?;
    if !metadata.is_file() || metadata.len() > limit { return Err("snapshot size or type refused".into()); }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data).map_err(|_| "snapshot read failure")?;
    if data.len() as u64 > limit { return Err("snapshot object too large".into()); }
    Ok(data)
}
impl Snapshot {
    fn load(config: &SnapshotConfig) -> Result<Self, String> {
        if !hex_hash(&config.manifest_sha256) { return Err("invalid manifest digest".into()); }
        let root = config.root.canonicalize().map_err(|_| "snapshot root unavailable")?;
        if !root.is_dir() { return Err("snapshot root not a directory".into()); }
        let bytes = read_checked(&root, "snapshot.json", MAX_MANIFEST)?;
        if sha(&bytes) != config.manifest_sha256 { return Err("snapshot manifest digest mismatch".into()); }
        let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| "invalid snapshot manifest")?;
        if manifest.expires_unix == 0 || manifest.files.is_empty() || manifest.files.len() > MAX_FILES {
            return Err("snapshot manifest limits".into());
        }
        let mut files = BTreeMap::new();
        for entry in manifest.files {
            if !path_ok(&entry.path) || !hex_hash(&entry.sha256) || entry.size > MAX_OBJECT ||
                (entry.path.contains("/by-hash/") && by_hash(&entry.path) != Some(entry.sha256.as_str())) {
                return Err("invalid snapshot entry".into());
            }
            if files.insert(entry.path.clone(), entry).is_some() { return Err("duplicate snapshot path".into()); }
        }
        if manifest.packages.len() > MAX_FILES { return Err("snapshot package count limit".into()); }
        let mut packages = BTreeMap::new();
        for entry in manifest.packages {
            if !entry.path.starts_with("pool/") || !path_ok(&entry.path) ||
                !hex_hash(&entry.sha256) || entry.size > MAX_OBJECT {
                return Err("invalid authenticated package descriptor".into());
            }
            if files.get(&entry.path).is_some_and(|f| f.size != entry.size || f.sha256 != entry.sha256) ||
                packages.insert(entry.path.clone(),entry).is_some() {
                return Err("conflicting authenticated package descriptor".into());
            }
        }
        if config.warm_cache.is_some() && manifest.origin.as_deref() != Some("debian") {
            return Err("warming requires operator-pinned Debian manifest origin".into());
        }
        #[cfg(not(feature = "apt-warm"))]
        if config.warm_cache.is_some() { return Err("warming requires apt-warm build feature".into()); }
        #[cfg(feature = "apt-warm")]
        let warm = config.warm_cache.as_ref().map(|c| warm::WarmCache::open(c,&root)).transpose()?.map(Arc::new);
        Ok(Self { root, expires_unix: manifest.expires_unix, files, packages,
            #[cfg(feature = "apt-warm")] warm,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT)) })
    }
    fn read(&self, entry: &Entry) -> Result<Vec<u8>, String> {
        let data = read_checked(&self.root, &entry.path, entry.size)?;
        if data.len() as u64 != entry.size || sha(&data) != entry.sha256 {
            return Err("snapshot object integrity mismatch".into());
        }
        Ok(data)
    }
}
/// The binary passes its actual listen addresses and registry policy here before
/// mounting the public package compatibility route.
pub fn validate_mount(address: SocketAddr, metrics: SocketAddr, auth_required: bool,
    private_registry: bool, oci_enabled: bool) -> Result<(), String> {
    if !address.ip().is_loopback() || !metrics.ip().is_loopback() {
        return Err("apt_snapshot requires loopback-only registry and metrics listeners".into());
    }
    if auth_required || private_registry || oci_enabled {
        return Err("apt_snapshot is refused on authenticated/private registries or with OCI enabled".into());
    }
    Ok(())
}
/// The caller must explicitly opt-in, bind loopback, and mount only operator
/// verified public repository bytes. Never mount this on an authenticated
/// private registry: the package reader has no private credential boundary.
pub fn router(config: &SnapshotConfig) -> Result<Router, String> {
    Ok(router_from_state(Snapshot::load(config)?))
}
fn router_from_state(state: Snapshot) -> Router {
    Router::new().route("/apt/{*path}", get(serve)).with_state(Arc::new(state))
}
fn reply(status: StatusCode) -> Response {
    Response::builder().status(status).header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty()).expect("fixed headers")
}
#[derive(Debug, PartialEq, Eq)]
enum Range { Whole, Part(usize, usize), Unsatisfiable }
fn number(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { None } else { s.parse().ok() }
}
fn range(value: &str, n: usize) -> Range {
    let Some(spec) = value.strip_prefix("bytes=") else { return Range::Whole };
    if spec.contains(',') { return Range::Whole; } // no multipart; valid full response
    let Some((a,b)) = spec.split_once('-') else { return Range::Whole };
    if n == 0 { return Range::Unsatisfiable; }
    if a.is_empty() {
        return match number(b) {
            Some(v) if v > 0 => Range::Part(n.saturating_sub(v), n-1),
            Some(_) => Range::Unsatisfiable,
            None => Range::Whole,
        }
    }
    let Some(a) = number(a) else { return Range::Whole };
    let b = if b.is_empty() { n-1 } else {
        let Some(b) = number(b) else { return Range::Whole };
        b.min(n-1)
    };
    if a >= n || a > b { Range::Unsatisfiable } else { Range::Part(a,b) }
}
async fn serve(State(snapshot): State<Arc<Snapshot>>, Path(path): Path<String>, method: Method, uri: Uri, headers: HeaderMap) -> Response {
    if uri.query().is_some() || !path_ok(&path) { return reply(StatusCode::NOT_FOUND); }
    let local = snapshot.files.get(&path).cloned();
    let Some(entry) = local.clone().or_else(|| snapshot.packages.get(&path).cloned()) else { return reply(StatusCode::NOT_FOUND); };
    // Expired metadata never looks fresh. Previously authenticated immutable
    // by-hash or pool bytes remain available; the client enforces signed expiry.
    if path.starts_with("dists/") && by_hash(&path).is_none() &&
        !now().is_some_and(|t| t < snapshot.expires_unix) {
        return reply(StatusCode::SERVICE_UNAVAILABLE);
    }
    let Ok(permit) = snapshot.permits.clone().try_acquire_owned() else { return reply(StatusCode::SERVICE_UNAVAILABLE); };
    let expected = entry.sha256.clone();
    let (data, cache_status) = if local.is_some() {
        let worker = snapshot.clone();
        let Ok(Ok(data)) = tokio::task::spawn_blocking(move || {
            let bytes=worker.read(&entry)?;
            Ok::<_,String>(Bytes::from_owner(VerifiedBytes{bytes,_permit:permit}))
        }).await else { return reply(StatusCode::BAD_GATEWAY); };
        (data, "verified-local")
    } else {
        #[cfg(not(feature = "apt-warm"))]
        { return reply(StatusCode::NOT_FOUND); }
        #[cfg(feature = "apt-warm")]
        {
            let Some(cache) = snapshot.warm.as_ref() else { return reply(StatusCode::NOT_FOUND); };
            match cache.read_or_fetch(&entry,snapshot.expires_unix,method == Method::GET,permit).await {
                Ok(v) => v,
                Err(error) => return reply(error.status()),
            }
        }
    };
    if path.starts_with("dists/") && by_hash(&path).is_none() &&
        !now().is_some_and(|t| t < snapshot.expires_unix) {
        return reply(StatusCode::SERVICE_UNAVAILABLE);
    }
    let etag = format!("\"{expected}\"");
    if headers.contains_key(header::IF_MATCH) &&
        !headers.get_all(header::IF_MATCH).iter().filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(',')).map(str::trim)
        .any(|t| t == "*" || t == etag) {
        return reply(StatusCode::PRECONDITION_FAILED);
    }
    if headers.get_all(header::IF_NONE_MATCH).iter().filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(',')).map(str::trim)
        .any(|t| t == "*" || t == etag || t.strip_prefix("W/") == Some(etag.as_str())) {
        return Response::builder().status(StatusCode::NOT_MODIFIED).header(header::ETAG, etag)
            .header(header::CACHE_CONTROL,"no-store").body(Body::empty()).expect("fixed headers");
    }
    let n = data.len();
    let mode = if method == Method::GET &&
        headers.get(header::IF_RANGE).is_none_or(|h| h.to_str().ok() == Some(etag.as_str())) {
        headers.get(header::RANGE).and_then(|h| h.to_str().ok()).map_or(Range::Whole, |h| range(h,n))
    } else { Range::Whole };
    let (status, data, content_range) = match mode {
        Range::Whole => (StatusCode::OK, data, None),
        Range::Part(a,b) => (StatusCode::PARTIAL_CONTENT, data.slice(a..=b), Some(format!("bytes {a}-{b}/{n}"))),
        Range::Unsatisfiable => (StatusCode::RANGE_NOT_SATISFIABLE, Bytes::new(), Some(format!("bytes */{n}"))),
    };
    let mut res = Response::builder().status(status).header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, "no-store").header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, "application/octet-stream").header(header::CONTENT_LENGTH, data.len().to_string())
        .header("x-freighter-apt-cache", cache_status);
    if let Some(content_range) = content_range { res = res.header(header::CONTENT_RANGE, content_range); }
    res.body(if method == Method::HEAD { Body::empty() } else { Body::from(data) }).expect("validated headers")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use tower::ServiceExt;
    use std::fs;

    fn fixture(expiry: u64) -> (tempfile::TempDir, SnapshotConfig, String) {
        let dir = tempfile::tempdir().unwrap();
        let data = b"0123456789";
        let hash = sha(data);
        let path = format!("dists/test/main/by-hash/SHA256/{hash}");
        for p in [&path, "dists/test/InRelease", "pool/example.deb"] {
            let file = dir.path().join(p);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file,data).unwrap();
        }
        let files = [&path, "dists/test/InRelease", "pool/example.deb"].map(|p| serde_json::json!({"path":p,"sha256":hash,"size":data.len()}));
        let manifest = serde_json::to_vec(&serde_json::json!({"expires_unix":expiry,"files":files})).unwrap();
        fs::write(dir.path().join("snapshot.json"), &manifest).unwrap();
        let config = SnapshotConfig{root:dir.path().to_path_buf(),manifest_sha256:sha(&manifest),warm_cache:None};
        (dir,config,path)
    }
    async fn request(router: &Router, path: &str, method: Method, headers: &[(&str,&str)]) -> (StatusCode, HeaderMap, Bytes) {
        let mut req = Request::builder().method(method).uri(path);
        for &(k,v) in headers { req = req.header(k,v); }
        let res = router.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let (parts, body) = res.into_parts();
        (parts.status,parts.headers,to_bytes(body,MAX_OBJECT as usize).await.unwrap())
    }
    #[tokio::test]
    async fn actual_axum_reads_ranges_head_conditional_and_hash() {
        let (_dir,c,path) = fixture(now().unwrap()+60);
        let router = router(&c).unwrap();
        let p = format!("/apt/{path}");
        let (status,h,b) = request(&router,&p,Method::GET,&[]).await;
        assert_eq!((status,b.as_ref()),(StatusCode::OK,b"0123456789".as_slice()));
        let etag = h[header::ETAG].to_str().unwrap();
        drop(b);
        let (status,h,b) = request(&router,&p,Method::GET,&[("range","bytes=2-4")]).await;
        assert_eq!((status,b.as_ref()),(StatusCode::PARTIAL_CONTENT,b"234".as_slice()));
        assert_eq!(h[header::CONTENT_RANGE],"bytes 2-4/10");
        drop(b);
        let (status,h,b) = request(&router,&p,Method::GET,&[("range","bytes=-3"),("if-range",etag)]).await;
        assert_eq!((status,b.as_ref()),(StatusCode::PARTIAL_CONTENT,b"789".as_slice()));
        assert_eq!(h[header::CONTENT_RANGE],"bytes 7-9/10");
        drop(b);
        let (status,_,b) = request(&router,&p,Method::GET,&[("range","bytes=1-2"),("if-range","\"old\"")]).await;
        assert_eq!((status,b.len()),(StatusCode::OK,10));
        drop(b);
        let (status,h,b) = request(&router,&p,Method::GET,&[("range","bytes=10-")]).await;
        assert_eq!((status,b.len()),(StatusCode::RANGE_NOT_SATISFIABLE,0));
        assert_eq!(h[header::CONTENT_RANGE],"bytes */10");
        let (status,h,b) = request(&router,&p,Method::HEAD,&[]).await;
        assert_eq!((status,b.len()),(StatusCode::OK,0));
        assert_eq!(h[header::CONTENT_LENGTH],"10");
        assert_eq!(request(&router,&p,Method::GET,&[("if-none-match",etag)]).await.0,StatusCode::NOT_MODIFIED);
        assert_eq!(request(&router,&p,Method::GET,&[("if-match","\"bad\"")]).await.0,StatusCode::PRECONDITION_FAILED);
    }
    #[tokio::test]
    async fn expired_mutable_metadata_but_cached_artifact_and_integrity_fail_closed() {
        let (dir,c,path) = fixture(1);
        let router = router(&c).unwrap();
        assert_eq!(request(&router,"/apt/dists/test/InRelease",Method::GET,&[]).await.0,StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(request(&router,&format!("/apt/{path}"),Method::GET,&[]).await.0,StatusCode::OK);
        assert_eq!(request(&router,"/apt/pool/example.deb",Method::GET,&[]).await.0,StatusCode::OK);
        fs::write(dir.path().join("pool/example.deb"),b"012345678X").unwrap();
        assert_eq!(request(&router,"/apt/pool/example.deb",Method::GET,&[]).await.0,StatusCode::BAD_GATEWAY);
        for p in ["/apt/pool/missing.deb","/apt/pool/%2e%2e/snapshot.json","/apt/pool/example.deb?url=not-a-path"] {
            assert!(!request(&router,p,Method::GET,&[]).await.0.is_success());
        }
        assert_eq!(request(&router,"/apt/pool/example.deb",Method::POST,&[]).await.0,StatusCode::METHOD_NOT_ALLOWED);
        let bad = SnapshotConfig{manifest_sha256:"0".repeat(64),..c};
        assert!(super::router(&bad).is_err());
    }
    #[tokio::test]
    async fn four_held_bodies_bound_verified_bytes_and_release_permits() {
        let (_dir,c,_) = fixture(now().unwrap()+60);
        let router = router(&c).unwrap();
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT {
            let req = Request::builder().uri("/apt/pool/example.deb").body(Body::empty()).unwrap();
            let res = router.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(),StatusCode::OK);
            held.push(res);
        }
        assert_eq!(request(&router,"/apt/pool/example.deb",Method::GET,&[]).await.0,StatusCode::SERVICE_UNAVAILABLE);
        drop(held.pop());
        assert_eq!(request(&router,"/apt/pool/example.deb",Method::GET,&[]).await.0,StatusCode::OK);
    }
    #[tokio::test]
    #[ignore = "requires separately fetched verified official Debian fixture"]
    async fn official_debian_signed_index_snapshot_through_actual_router() {
        let root=PathBuf::from(std::env::var("FREIGHTER_APT_OFFICIAL_ROOT").unwrap());
        let config=SnapshotConfig{root,manifest_sha256:std::env::var("FREIGHTER_APT_OFFICIAL_MANIFEST").unwrap(),warm_cache:None};
        let router=router(&config).unwrap();
        let anchor="/apt/dists/trixie-updates/InRelease";
        let index="/apt/dists/trixie-updates/main/binary-amd64/Packages.xz";
        let byhash="/apt/dists/trixie-updates/main/binary-amd64/by-hash/SHA256/eea860c5dea11680e64299adb2736c2367c4235763a66f2b70ca61ce1b51978a";
        let (status,_,bytes)=request(&router,anchor,Method::GET,&[]).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(sha(&bytes),"4a73d5f43b002f62292540ef47e181816b0000b685ff3c02ce087a9b7d1832d8");
        drop(bytes);
        let (status,_,bytes)=request(&router,index,Method::GET,&[]).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(bytes.len(),1108);
        assert_eq!(sha(&bytes),"eea860c5dea11680e64299adb2736c2367c4235763a66f2b70ca61ce1b51978a");
        let (status,h,part)=request(&router,byhash,Method::GET,&[("range","bytes=10-29")]).await;
        assert_eq!(status,StatusCode::PARTIAL_CONTENT);
        assert_eq!(h[header::CONTENT_RANGE],"bytes 10-29/1108");
        assert_eq!(part,&bytes[10..30]);
        assert_eq!(request(&router,"/apt/pool/main/t/tzdata/tzdata_2026f-0+deb13u1_all.deb",Method::GET,&[]).await.0,StatusCode::NOT_FOUND);
    }
    #[test]
    fn mount_admission_refuses_non_loopback_or_private_registry() {
        let local="127.0.0.1:3142".parse().unwrap();
        let ipv6="[::1]:3142".parse().unwrap();
        let wild="0.0.0.0:3142".parse().unwrap();
        assert!(validate_mount(local,ipv6,false,false,false).is_ok());
        assert!(validate_mount(wild,local,false,false,false).is_err());
        assert!(validate_mount(local,wild,false,false,false).is_err());
        for (auth,private,oci) in [(true,false,false),(false,true,false),(false,false,true)] {
            assert!(validate_mount(local,local,auth,private,oci).is_err());
        }
    }
    #[test]
    fn explicit_range_edge_cases() {
        assert_eq!(range("bytes=0-999", 10),Range::Part(0,9));
        assert_eq!(range("bytes=1-", 10),Range::Part(1,9));
        assert_eq!(range("bytes=-0", 10),Range::Unsatisfiable);
        assert_eq!(range("bytes=2-1", 10),Range::Unsatisfiable);
        assert_eq!(range("bytes=0-1,5-8", 10),Range::Whole);
        assert_eq!(range("bytes=0-", 0),Range::Unsatisfiable);
    }
}
