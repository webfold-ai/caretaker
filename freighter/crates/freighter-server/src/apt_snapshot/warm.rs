//! Bounded fixed-origin package warming. Package identity comes from the
//! operator-pinned, GPG-sealed Packages manifest, never from a client URL.
use super::{Entry, WarmConfig, VerifiedBytes, MAX_OBJECT, hex_hash, now, path_ok, read_checked, sha};
use axum::{body::Bytes, http::StatusCode};
use std::{fs::{self, File, OpenOptions}, io::Write, path::{Path, PathBuf}, sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering}}, time::Duration};
use tokio::{sync::{Mutex, OwnedSemaphorePermit}, time::{Instant, timeout_at}};

const SHARDS: usize = 64;
const DEADLINE: Duration = Duration::from_secs(15);
const NEGATIVE_COOLDOWN: Duration = Duration::from_secs(2);
const DEBIAN_ORIGIN: &str = "https://deb.debian.org/debian/";
const MAX_QUOTA: u64 = 1 << 40;
const DISK_BLOCK: u64 = 4096;
fn charge(size:u64)->u64 { size.max(1).div_ceil(DISK_BLOCK)*DISK_BLOCK }

#[derive(Clone, Copy, Debug)]
pub(super) enum WarmError { Cold, Unavailable, Integrity }
impl WarmError {
    pub(super) fn status(self) -> StatusCode {
        match self { Self::Cold => StatusCode::NOT_FOUND, Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Integrity => StatusCode::BAD_GATEWAY }
    }
}
type Failure = Option<(String, Instant, WarmError)>;
struct Reservation { total: Arc<AtomicU64>, size: u64, committed: bool }
impl Drop for Reservation {
    fn drop(&mut self) { if !self.committed { self.total.fetch_sub(self.size,Ordering::AcqRel); } }
}
pub(super) struct WarmCache {
    root: PathBuf,
    _exclusive: File,
    client: reqwest::Client,
    origin: String,
    used: Arc<AtomicU64>,
    quota: u64,
    poisoned: AtomicBool,
    shards: [Arc<Mutex<Failure>>; SHARDS],
}
fn client(https_only: bool) -> Result<reqwest::Client,String> {
    reqwest::Client::builder().https_only(https_only).no_proxy()
        .redirect(reqwest::redirect::Policy::none()).connect_timeout(Duration::from_secs(3))
        .read_timeout(Duration::from_secs(5)).timeout(DEADLINE)
        .build().map_err(|_|"cannot create fixed-origin APT client".into())
}
fn open_root(root: &Path, snapshot: &Path, quota: u64) -> Result<(PathBuf,File,u64),String> {
    if quota == 0 || quota > MAX_QUOTA { return Err("invalid APT cache quota".into()); }
    let root=root.canonicalize().map_err(|_|"cache root unavailable")?;
    if !root.is_dir() || root.starts_with(snapshot) || snapshot.starts_with(&root) {
        return Err("cache root must be a separate operator-owned directory".into());
    }
    let lock_path=root.join(".freighter.lock");
    if fs::symlink_metadata(&lock_path).is_ok_and(|m| !m.is_file() || m.file_type().is_symlink()) {
        return Err("invalid cache lock path".into());
    }
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(lock_path).map_err(|_|"cache lock unavailable")?;
    lock.try_lock().map_err(|_|"another process owns this APT cache")?;
    // Only the exclusive owner may perform restart recovery. Partial files
    // have never been acknowledged; retire them before accepting more usage.
    let mut used=0u64;
    for item in fs::read_dir(&root).map_err(|_|"cache inventory unavailable")? {
        let item=item.map_err(|_|"cache inventory failure")?;
        let name=item.file_name().into_string().map_err(|_|"non-UTF8 cache path")?;
        if name==".freighter.lock" { continue; }
        let ty=item.file_type().map_err(|_|"cache entry inaccessible")?;
        if !ty.is_file() { return Err("non-regular cache entry refused".into()); }
        if name.strip_suffix(".partial").is_some_and(hex_hash) {
            fs::remove_file(item.path()).map_err(|_|"orphan staging recovery failed")?;
        } else {
            if !hex_hash(&name) { return Err("unexpected file in dedicated APT cache".into()); }
            let size=item.metadata().map_err(|_|"cache metadata unavailable")?.len();
            if size>MAX_OBJECT { return Err("oversized cache entry refused".into()); }
            used=used.checked_add(charge(size)).ok_or("cache quota overflow")?;
        }
    }
    if used>quota { return Err("existing APT cache exceeds quota".into()); }
    File::open(&root).and_then(|d|d.sync_all()).map_err(|_|"cache recovery sync failed")?;
    Ok((root,lock,used))
}
impl WarmCache {
    pub(super) fn open(config:&WarmConfig,snapshot:&Path)->Result<Self,String> {
        let (root,lock,used)=open_root(&config.root,snapshot,config.max_cache_bytes)?;
        Ok(Self{root,_exclusive:lock,client:client(true)?,origin:DEBIAN_ORIGIN.into(),
            used:Arc::new(AtomicU64::new(used)),quota:config.max_cache_bytes,poisoned:AtomicBool::new(false),
            shards:std::array::from_fn(|_|Arc::new(Mutex::new(None)))})
    }
    #[cfg(test)]
    pub(super) fn fixture_origin(&mut self, address: std::net::SocketAddr) {
        assert!(address.ip().is_loopback());
        self.origin=format!("http://{address}/debian/");
        self.client=client(false).unwrap();
    }
    fn reserve(&self,size:u64)->Result<Reservation,WarmError>{
        let size=charge(size);
        self.used.fetch_update(Ordering::AcqRel,Ordering::Acquire,|used|
            used.checked_add(size).filter(|n|*n<=self.quota)
        ).map_err(|_|WarmError::Unavailable)?;
        Ok(Reservation{total:self.used.clone(),size,committed:false})
    }
    fn read_cached(&self,entry:&Entry)->Result<Option<Vec<u8>>,WarmError>{
        let path=self.root.join(&entry.sha256);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound => return Ok(None),
            Ok(m) if m.is_file() && !m.file_type().is_symlink()=>{},
            _=>return Err(WarmError::Integrity)
        }
        let data=read_checked(&self.root,&entry.sha256,entry.size).map_err(|_|WarmError::Integrity)?;
        if data.len() as u64 != entry.size || sha(&data)!=entry.sha256 { return Err(WarmError::Integrity); }
        Ok(Some(data))
    }
    async fn fetch(&self,entry:&Entry)->Result<Vec<u8>,WarmError>{
        // Paths in the pinned manifest were validated as pool-relative; verify
        // at this boundary too. A request URL, header, query or range never
        // affects the upstream origin or requested representation.
        if !entry.path.starts_with("pool/") || !path_ok(&entry.path) || !hex_hash(&entry.sha256) ||
            entry.size>MAX_OBJECT { return Err(WarmError::Integrity); }
        let url=format!("{}{}",self.origin,entry.path);
        let mut response=self.client.get(url).header(reqwest::header::ACCEPT_ENCODING,"identity")
            .send().await.map_err(|_|WarmError::Unavailable)?;
        if response.status()!=reqwest::StatusCode::OK { return Err(WarmError::Unavailable); }
        if response.content_length().is_some_and(|n|n!=entry.size) ||
            response.headers().get(reqwest::header::CONTENT_ENCODING).is_some_and(|v|v.as_bytes()!=b"identity") {
            return Err(WarmError::Integrity);
        }
        let mut bytes=Vec::new();
        while let Some(chunk)=response.chunk().await.map_err(|_|WarmError::Unavailable)? {
            let size=bytes.len().checked_add(chunk.len()).ok_or(WarmError::Integrity)?;
            if size as u64>entry.size { return Err(WarmError::Integrity); }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() as u64!=entry.size || sha(&bytes)!=entry.sha256 { return Err(WarmError::Integrity); }
        Ok(bytes)
    }
    fn commit(&self,entry:&Entry,bytes:&[u8],expires:u64,reservation:&mut Reservation)->Result<(),WarmError>{
        let partial=self.root.join(format!("{}.partial",entry.sha256));
        let target=self.root.join(&entry.sha256);
        let result=(||->std::io::Result<()>{
            let mut temp=OpenOptions::new().write(true).create_new(true).open(&partial)?;
            temp.write_all(bytes)?;
            temp.sync_all()?;
            if !now().is_some_and(|t|t<expires){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"signed generation expired"));}
            fs::hard_link(&partial,&target)?; // atomic create, no overwrite
            reservation.committed=true; // account for durable-name candidate even if later sync fails
            fs::remove_file(&partial)?;
            File::open(&self.root)?.sync_all()?;
            Ok(())
        })();
        if result.as_ref().is_err_and(|e|e.kind()==std::io::ErrorKind::TimedOut) && !reservation.committed {
            if fs::remove_file(&partial).is_ok() {return Err(WarmError::Unavailable);}
        }
        if result.is_err(){
            // Under the lock there should be no writer. A failed commit/cleanup
            // invalidates the quota and publication witness until restart.
            self.poisoned.store(true,Ordering::Release);
            if partial.exists() { let _=fs::remove_file(partial); }
            return Err(WarmError::Integrity);
        }
        Ok(())
    }
    pub(super) async fn read_or_fetch(self:&Arc<Self>,entry:&Entry,expires:u64,allow_fetch:bool,
        permit:OwnedSemaphorePermit)->Result<(Bytes,&'static str),WarmError>{
        let deadline=Instant::now()+DEADLINE;
        let shard=usize::from(u8::from_str_radix(&entry.sha256[..2],16).map_err(|_|WarmError::Integrity)?)%SHARDS;
        let mut guard=timeout_at(deadline,self.shards[shard].clone().lock_owned()).await.map_err(|_|WarmError::Unavailable)?;
        if self.poisoned.load(Ordering::Acquire){return Err(WarmError::Integrity);}
        let worker=self.clone();
        let read_entry=entry.clone();
        // Blocking task retains its own memory permit until completion even
        // if a request is cancelled. No mutation in the read task.
        let (result,permit)=tokio::task::spawn_blocking(move || (worker.read_cached(&read_entry),permit))
            .await.map_err(|_|WarmError::Integrity)?;
        if let Some(bytes)=result? {
            return Ok((Bytes::from_owner(VerifiedBytes{bytes,_permit:permit}),"verified-cache-hit"));
        }
        if !allow_fetch {return Err(WarmError::Cold);}
        if !now().is_some_and(|t|t<expires){return Err(WarmError::Unavailable);}
        if let Some((d,t,e))=guard.as_ref(){
            if d==&entry.sha256 && t.elapsed()<NEGATIVE_COOLDOWN {return Err(*e);}
        }
        let mut reservation=self.reserve(entry.size)?;
        let bytes=match timeout_at(deadline,self.fetch(entry)).await {
            Ok(Ok(bytes))=>bytes,
            e=>{
                let err=match e{Ok(Err(err))=>err,_=>WarmError::Unavailable};
                *guard=Some((entry.sha256.clone(),Instant::now(),err));
                return Err(err);
            }
        };
        // Expiry during an upstream request may not turn a previously cold
        // package into a newly admitted object.
        if !now().is_some_and(|t|t<expires){return Err(WarmError::Unavailable);}
        let worker=self.clone();
        let commit_entry=entry.clone();
        // Keep both shard and quota reservation through the blocking commit,
        // even on request cancellation. A disk fsync has no portable absolute
        // deadline; do NOT acknowledge before it completes.
        tokio::task::spawn_blocking(move || {
            worker.commit(&commit_entry,&bytes,expires,&mut reservation)?;
            *guard=None;
            Ok((Bytes::from_owner(VerifiedBytes{bytes,_permit:permit}),"verified-cache-miss"))
        }).await.map_err(|_|WarmError::Integrity)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{Snapshot,SnapshotConfig,router_from_state};
    use axum::{Router,body::{Body,to_bytes},extract::{Path as AxPath,State},http::{Method,Request},response::IntoResponse,routing::get};
    use std::sync::atomic::AtomicUsize;
    use tower::ServiceExt;

    async fn upstream(State(hits):State<Arc<AtomicUsize>>, AxPath(path):AxPath<String>)->impl IntoResponse {
        hits.fetch_add(1,Ordering::SeqCst);
        match path.as_str(){
            "a.deb"=>(StatusCode::OK, b"valid-a".as_slice()).into_response(),
            "b.deb"=>(StatusCode::OK, b"corrupt".as_slice()).into_response(),
            "c.deb"=>(StatusCode::OK, b"valid-c".as_slice()).into_response(),
            "redirect.deb"=>(StatusCode::FOUND,[(axum::http::header::LOCATION,"http://127.0.0.1:1/not-followed")],"").into_response(),
            _=>StatusCode::NOT_FOUND.into_response()
        }
    }
    async fn listener()->(std::net::SocketAddr,Arc<AtomicUsize>,tokio::task::JoinHandle<()>) {
        let hits=Arc::new(AtomicUsize::new(0));
        let upstream=Router::new().route("/debian/pool/{*path}",get(upstream)).with_state(hits.clone());
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let task=tokio::spawn(async move {axum::serve(listener,upstream).await.unwrap()});
        (addr,hits,task)
    }
    fn fixture(parent:&Path,name:&str,cache:&Path,expires:u64,quota:u64)->SnapshotConfig {
        let root=parent.join(name);
        fs::create_dir_all(root.join("dists/test")).unwrap();
        fs::write(root.join("dists/test/InRelease"),b"fixture").unwrap();
        let packages=[("a.deb",b"valid-a"),("b.deb",b"valid-b"),("c.deb",b"valid-c"),("redirect.deb",b"valid-r")]
            .map(|(p,b)|serde_json::json!({"path":format!("pool/{p}"),"sha256":sha(b),"size":b.len()}));
        let raw=serde_json::to_vec(&serde_json::json!({
            "expires_unix":expires,"origin":"debian",
            "files":[{"path":"dists/test/InRelease","sha256":sha(b"fixture"),"size":7}],
            "packages":packages
        })).unwrap();
        fs::write(root.join("snapshot.json"),&raw).unwrap();
        SnapshotConfig{root,manifest_sha256:sha(&raw),warm_cache:Some(WarmConfig{root:cache.into(),max_cache_bytes:quota})}
    }
    fn make_router(config:&SnapshotConfig,addr:std::net::SocketAddr)->Router{
        let mut snapshot=Snapshot::load(config).unwrap();
        Arc::get_mut(snapshot.warm.as_mut().unwrap()).unwrap().fixture_origin(addr);
        router_from_state(snapshot)
    }
    async fn req(router:&Router,path:&str,method:Method)->(StatusCode,Option<String>,Vec<u8>) {
        let response=router.clone().oneshot(Request::builder().uri(path).method(method).body(Body::empty()).unwrap()).await.unwrap();
        let (parts,body)=response.into_parts();
        let cache=parts.headers.get("x-freighter-apt-cache").and_then(|v|v.to_str().ok()).map(str::to_owned);
        (parts.status,cache,to_bytes(body,MAX_OBJECT as usize).await.unwrap().to_vec())
    }
    #[tokio::test]
    async fn actual_cold_singleflight_warm_offline_restart_and_expiry() {
        let (addr,hits,task)=listener().await;
        let temp=tempfile::tempdir().unwrap();
        let cache=temp.path().join("cache");fs::create_dir(&cache).unwrap();
        let config=fixture(temp.path(),"snapshot1",&cache,now().unwrap()+60,3*DISK_BLOCK);
        let router=make_router(&config,addr);
        assert!(Snapshot::load(&config).is_err()); // exclusive process lock
        assert_eq!(req(&router,"/apt/pool/a.deb",Method::HEAD).await.0,StatusCode::NOT_FOUND);
        assert_eq!(req(&router,"/apt/pool/unknown.deb",Method::GET).await.0,StatusCode::NOT_FOUND);
        assert_eq!(hits.load(Ordering::SeqCst),0);
        let (x,y)=tokio::join!(req(&router,"/apt/pool/a.deb",Method::GET),req(&router,"/apt/pool/a.deb",Method::GET));
        assert_eq!((x.0,y.0),(StatusCode::OK,StatusCode::OK));assert_eq!(x.2,b"valid-a");assert_eq!(y.2,b"valid-a");
        let mut paths=[x.1.unwrap(),y.1.unwrap()];paths.sort();
        assert_eq!(paths,["verified-cache-hit","verified-cache-miss"]);
        assert_eq!(hits.load(Ordering::SeqCst),1);
        assert_eq!(fs::read(cache.join(sha(b"valid-a"))).unwrap(),b"valid-a");
        assert_eq!(req(&router,"/apt/pool/b.deb",Method::GET).await.0,StatusCode::BAD_GATEWAY);
        assert_eq!(req(&router,"/apt/pool/b.deb",Method::GET).await.0,StatusCode::BAD_GATEWAY);
        assert_eq!(hits.load(Ordering::SeqCst),2); // negative coalescing
        assert!(!cache.join(sha(b"valid-b")).exists());
        assert_eq!(req(&router,"/apt/pool/redirect.deb",Method::GET).await.0,StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hits.load(Ordering::SeqCst),3);
        drop(router);
        task.abort(); let _=task.await;
        // Still-fresh generation while upstream is actually unavailable.
        let offline=make_router(&config,addr);
        let (status,cache_status,data)=req(&offline,"/apt/pool/a.deb",Method::GET).await;
        assert_eq!((status,cache_status.as_deref(),data.as_slice()),(StatusCode::OK,Some("verified-cache-hit"),b"valid-a".as_slice()));
        assert_eq!(req(&offline,"/apt/pool/c.deb",Method::GET).await.0,StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hits.load(Ordering::SeqCst),3);
        drop(offline);
        // Simulate crash leftover staging. New process rebuilds accounting under lock.
        let orphan=cache.join(format!("{}.partial",sha(b"orphan")));fs::write(&orphan,b"unfinished").unwrap();
        let expired=fixture(temp.path(),"snapshot2",&cache,1,3*DISK_BLOCK);
        let router=make_router(&expired,addr);
        assert!(!orphan.exists());
        assert_eq!(req(&router,"/apt/dists/test/InRelease",Method::GET).await.0,StatusCode::SERVICE_UNAVAILABLE);
        let (status,cache_status,data)=req(&router,"/apt/pool/a.deb",Method::GET).await;
        assert_eq!((status,cache_status.as_deref(),data.as_slice()),(StatusCode::OK,Some("verified-cache-hit"),b"valid-a".as_slice()));
        assert_eq!(req(&router,"/apt/pool/c.deb",Method::GET).await.0,StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hits.load(Ordering::SeqCst),3);
        fs::write(cache.join(sha(b"valid-a")),b"corrupt").unwrap();
        assert_eq!(req(&router,"/apt/pool/a.deb",Method::GET).await.0,StatusCode::BAD_GATEWAY);
    }
    #[tokio::test]
    async fn quota_capacity_counts_committed_and_failures_release_reservation() {
        let (addr,hits,task)=listener().await;
        let temp=tempfile::tempdir().unwrap();let cache=temp.path().join("cache");fs::create_dir(&cache).unwrap();
        let config=fixture(temp.path(),"snapshot",&cache,now().unwrap()+60,DISK_BLOCK);
        let router=make_router(&config,addr);
        assert_eq!(req(&router,"/apt/pool/b.deb",Method::GET).await.0,StatusCode::BAD_GATEWAY);
        assert_eq!(req(&router,"/apt/pool/a.deb",Method::GET).await.0,StatusCode::OK);
        assert_eq!(req(&router,"/apt/pool/c.deb",Method::GET).await.0,StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hits.load(Ordering::SeqCst),2);
        assert_eq!(req(&router,"/apt/pool/a.deb",Method::GET).await.0,StatusCode::OK);
        drop(router);task.abort();let _=task.await;
    }
}
