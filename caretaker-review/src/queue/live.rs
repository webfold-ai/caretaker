//! Long poll the private normalized review feed. The caller must durably
//! save the updated queue and revision together before polling again.
use super::*;

#[derive(serde::Deserialize)]
struct Delivery {
    rev: u64,
    stream: String,
    id: String,
    data: String,
}
// Private, operator-managed iotaDB listener. Only the last processed event
// can advance a cursor. A table head may include other streams or pages.
async fn receive(
    address: std::net::SocketAddr,
    stream: &str,
    since: u64,
) -> Result<Option<Delivery>, String> {
    if !address.ip().is_loopback()
        || stream.is_empty()
        || stream.len() > 200
        || !stream
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("invalid local subscription".into());
    }
    let url = format!(
        "http://{address}/agent-updates/events?stream={stream}&since={since}&limit=1&wait_ms=1000"
    );
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|_| "client init")?;
    let response = client
        .get(&url)
        .send()
        .await
        .map_err(|_| "iotaDB unavailable")?;
    if response.status().as_u16() != 200 {
        return Err("iotaDB read failed".into());
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "invalid iotaDB response")?
    {
        if chunk.len() > 1048576 - bytes.len() {
            return Err("oversized delivery".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    let body = std::str::from_utf8(&bytes).map_err(|_| "invalid encoding")?;
    if body.is_empty() {
        return Ok(None);
    }
    if body.len() > 1048576 {
        return Err("oversized event".into());
    }
    let event: Delivery = serde_json::from_str(&body).map_err(|_| "malformed event")?;
    if event.rev <= since || event.stream != stream || event.id.is_empty() {
        return Err("foreign or stale event".into());
    }
    Ok(Some(event))
}

impl ReviewQueue {
    /// Feed producers authenticate the webhook before appending it. Require
    /// a fresh tenant/repository check even on close or merge events.
    pub async fn poll_iotadb(
        &mut self,
        address: std::net::SocketAddr,
        tenant: &TenantId,
        since: u64,
        authorize: impl FnOnce(&NormalisedEvent) -> bool,
    ) -> Result<Option<(u64, Option<ReviewCandidate>)>, String> {
        let stream = format!("review_{tenant}");
        let Some(event) = receive(address, &stream, since).await? else {
            return Ok(None);
        };
        let change: NormalisedEvent =
            serde_json::from_str(&event.data).map_err(|_| "invalid review change")?;
        if &change.tenant_id != tenant
            || change.delivery_id.as_deref() != Some(event.id.as_str())
            || !authorize(&change)
        {
            return Err("unauthorized delivery".into());
        }
        Ok(Some((event.rev, self.upsert_event(change))))
    }
}

impl ReviewQueue {
    /// Poll against a private snapshot. Commit only from the serial intake loop.
    pub async fn next_review_delivery(
        &mut self,
        address: std::net::SocketAddr,
        tenant: &TenantId,
        provider: &str,
        instance: &str,
        repository: &str,
    ) -> Result<Option<Option<ReviewCandidate>>, String> {
        let key = tenant.to_string();
        let since = self
            .delivery_revisions
            .get(&key)
            .copied()
            .unwrap_or_default();
        let Some((rev, candidate)) = self
            .poll_iotadb(address, tenant, since, |event| {
                if event.provider.to_string() != provider || event.instance != instance {
                    return false;
                }
                let id = match &event.payload {
                    NormalisedPayload::ChangeOpened(change)
                    | NormalisedPayload::ChangeRevisionUpdated(change) => {
                        if change.repository.provider != event.provider
                            || change.repository.instance != instance
                        {
                            return false;
                        }
                        &change.repository.id
                    }
                    NormalisedPayload::ChangeClosed { repository_id, .. }
                    | NormalisedPayload::ChangeMerged { repository_id, .. } => repository_id,
                    _ => return false,
                };
                id.to_string() == repository
            })
            .await?
        else {
            return Ok(None);
        };
        self.delivery_revisions.insert(key, rev);
        Ok(Some(candidate))
    }
    /// Exclusive owner loop. Advance cursor with queue state even for a
    /// deduplicated revision. Reopen the store after any save failure.
    pub async fn watch_iotadb(
        &mut self,
        store: &crate::store::ReviewQueueStore,
        address: std::net::SocketAddr,
        tenant: &TenantId,
        mut authorize: impl FnMut(&NormalisedEvent) -> bool,
        mut running: impl FnMut() -> bool,
    ) -> Result<(), String> {
        let key = tenant.to_string();
        while running() {
            let since = self
                .delivery_revisions
                .get(&key)
                .copied()
                .unwrap_or_default();
            let Some((rev, _)) = self
                .poll_iotadb(address, tenant, since, &mut authorize)
                .await?
            else {
                continue;
            };
            self.delivery_revisions.insert(key.clone(), rev);
            store
                .save(self)
                .map_err(|_| "review queue checkpoint failed")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ReviewQueueStore;
    #[tokio::test]
    async fn rejected_then_accepted_close_persists_only_authorized_revision() {
        use std::io::{Read, Write};
        let tenant = TenantId::generate();
        let repo = caretaker_domain::RepositoryId::generate();
        let provider = caretaker_domain::ProviderKind::Github;
        let event = NormalisedEvent {
            tenant_id: tenant.clone(),
            provider,
            instance: "forge".into(),
            delivery_id: Some("x".into()),
            observed_at: Utc::now(),
            payload: NormalisedPayload::ChangeClosed {
                repository_id: repo.clone(),
                native_change_id: "17".into(),
                reason: None,
            },
        };
        let stream = format!("review_{tenant}");
        let body=serde_json::json!({"rev":7,"id":"x","stream":stream,"data":serde_json::to_string(&event).unwrap()}).to_string();
        let opened = NormalisedEvent {
            payload: NormalisedPayload::ChangeOpened(caretaker_forge::ChangeOpenedEvent {
                repository: caretaker_domain::RepositoryRef {
                    id: repo.clone(),
                    provider: caretaker_domain::ProviderKind::Github,
                    instance: "other".into(),
                    native_id: "team/repo".into(),
                    canonical_uri: "https://forge.invalid/team/repo".into(),
                    default_branch: caretaker_domain::BranchName::new("main"),
                },
                native_change_id: "17".into(),
                title: "x".into(),
                body: String::new(),
                source_branch: caretaker_domain::BranchName::new("branch"),
                source_head_sha: caretaker_domain::GitSha::new("1".repeat(40)),
                target_branch: caretaker_domain::BranchName::new("main"),
                base_sha: caretaker_domain::GitSha::new("0".repeat(40)),
                author: "actor".into(),
                is_fork: false,
                is_draft: false,
                web_url: String::new(),
                labels: vec![],
            }),
            ..event
        };
        let denied=serde_json::json!({"rev":7,"id":"x","stream":stream,"data":serde_json::to_string(&opened).unwrap()}).to_string();
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for (since, out) in [(0, &body[..]), (0, &denied[..]), (0, &body[..]), (7, "")] {
                let (mut conn, _) = socket.accept().unwrap();
                conn.set_read_timeout(Some(std::time::Duration::from_secs(4)))
                    .unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    let mut b = [0; 1024];
                    let n = conn.read(&mut b).unwrap();
                    assert!(n > 0 && bytes.len() < 16384);
                    bytes.extend_from_slice(&b[..n]);
                }
                assert!(String::from_utf8(bytes)
                    .unwrap()
                    .contains(&format!("stream={stream}&since={since}&")));

                write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    out.len(),
                    out
                )
                .unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let (store, mut queue) = ReviewQueueStore::open(&path).unwrap();
        let p = provider.to_string();
        assert!(queue
            .next_review_delivery(addr, &tenant, &p, "forge", "other")
            .await
            .is_err());
        assert_eq!(queue, ReviewQueue::default());
        assert!(queue
            .next_review_delivery(addr, &tenant, &p, "forge", &repo.to_string())
            .await
            .is_err());
        assert_eq!(queue, ReviewQueue::default());
        assert_eq!(
            queue
                .next_review_delivery(addr, &tenant, &p, "forge", &repo.to_string())
                .await
                .unwrap(),
            Some(None)
        );
        store.save(&queue).unwrap();
        let (_, mut restored) = ReviewQueueStore::open(&path).unwrap();
        assert!(restored
            .next_review_delivery(addr, &tenant, &p, "forge", &repo.to_string())
            .await
            .unwrap()
            .is_none());
        server.join().unwrap();
    }
}
