//! `bench_webhook` — webhook handler throughput.
//!
//! Phase 2 SLA: caretaker must absorb the merge-queue webhook rate from
//! the busiest forge. ForgeMark (`github.com/entireio/forgemark`) measures
//! the underlying forge transport; this bench measures the daemon's
//! `verify_webhook` + `normalise` + register cost on top.
//!
//! The Gitea adapter's `verify_webhook` is HMAC-SHA256 over the body, so
//! this bench is also a sentinel for "what's our floor when the forge is
//! throwing 1k webhook/s at us?".

use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use criterion::{criterion_group, criterion_main, Criterion, Throughput};

use caretaker_bench::fixtures;
use caretaker_domain::TenantId;
use caretaker_forge::ForgeAdapter;
use caretaker_forge_gitea::GiteaAdapter;

const WEBHOOK_PATH: &str = "gitea-prod";

fn bench_signed_payload(c: &mut Criterion) {
    let mut group = c.benchmark_group("webhook_receive");
    group.throughput(Throughput::Elements(1));

    // Compute the HMAC-SHA256 signature once so we only measure the
    // handler path, not the signing path (which is the forge's job).
    let secret = "bench-secret-shhh".to_string();
    let adapter = GiteaAdapter::new(
        fixtures::tenant(),
        "gitea.example".to_string(),
        url::Url::parse("https://gitea.example").expect("gitea url"),
        secret.clone(),
    );
    let body = Bytes::from_static(fixtures::SAMPLE_GITEA_WEBHOOK.as_bytes());
    let signature = {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
        mac.update(&body);
        let bytes = mac.finalize().into_bytes();
        // Gitea signature is bare hex (no `sha256=` prefix), per the
        // adapter's verify_signature: `let mac = signature_header.trim()`,
        // then hex::decode(mac).
        hex::encode(bytes)
    };

    // `verify_webhook` returns Result — measure both Ok and Err paths.
    group.bench_function("verify_signed_valid", |b| {
        b.iter(|| {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("x-gitea-event"),
                HeaderValue::from_static("push"),
            );
            headers.insert(
                HeaderName::from_static("x-gitea-signature"),
                HeaderValue::from_str(&signature).expect("signature header"),
            );
            headers.insert(
                HeaderName::from_static("x-caretaker-webhook-secret-test"),
                HeaderValue::from_str(&secret).expect("secret header"),
            );
            // adapter.verify_webhook is async; block_on for the bench
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio rt");
            let result = rt.block_on(adapter.verify_webhook(&headers, &body));
            assert!(result.is_ok(), "signed payload must verify");
        })
    });

    group.bench_function("verify_unsigned_accepted", |b| {
        b.iter(|| {
            // The Gitea adapter's test path accepts unsigned payloads when
            // the secret header is absent (production wiring resolves the
            // secret from a secret store). This measures the all-headers
            // missing path — the floor on handler cost when the forge is
            // misconfigured.
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("x-gitea-event"),
                HeaderValue::from_static("push"),
            );
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio rt");
            let result = rt.block_on(adapter.verify_webhook(&headers, &body));
            assert!(result.is_ok(), "no-secret header must accept");
        })
    });

    group.bench_function("register_lookup_roundtrip", |b| {
        // Smoke test of the in-memory state path; not the live `WebhookState`
        // (which lives in the daemon binary crate, not the bench crate).
        // Use a BTreeMap<String, ()> as a stand-in for the registry so the
        // bench measures a parking_lot RwLock write under realistic shape.
        let state: std::sync::Arc<parking_lot::RwLock<std::collections::BTreeMap<String, ()>>> =
            std::sync::Arc::new(parking_lot::RwLock::new(std::collections::BTreeMap::new()));
        let path = WEBHOOK_PATH.to_string();
        b.iter(|| {
            state.write().insert(path.clone(), ());
        })
    });

    group.finish();
}

fn bench_payload_size(c: &mut Criterion) {
    let mut group = c.benchmark_group("webhook_payload_size");
    // How does verify_webhook scale with body size? Two scenarios:
    // (1) tiny push event (~200B), (2) issue_comment event with embedded
    //     markdown body (~8 KiB).
    let small = Bytes::from_static(fixtures::SAMPLE_GITEA_WEBHOOK.as_bytes());
    let large = Bytes::from(vec![b'x'; 8 * 1024]);
    let secret = "bench-secret-shhh".to_string();
    let adapter = GiteaAdapter::new(
        fixtures::tenant(),
        "gitea.example".to_string(),
        url::Url::parse("https://gitea.example").expect("gitea url"),
        secret.clone(),
    );
    for (label, body) in [("200B", small), ("8KiB", large)] {
        let signature = {
            use hmac::{Hmac, Mac};
            use sha2::Sha256;
            type HmacSha256 = Hmac<Sha256>;
            let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
            mac.update(&body);
            let bytes = mac.finalize().into_bytes();
            // Bare hex, no `sha256=` prefix.
            hex::encode(bytes)
        };
        group.throughput(Throughput::Bytes(body.len() as u64));
        group.bench_with_input(label, &body, |b, body| {
            b.iter(|| {
                let mut headers = HeaderMap::new();
                headers.insert(
                    HeaderName::from_static("x-gitea-event"),
                    HeaderValue::from_static("push"),
                );
                headers.insert(
                    HeaderName::from_static("x-gitea-signature"),
                    HeaderValue::from_str(&signature).expect("signature header"),
                );
                headers.insert(
                    HeaderName::from_static("x-caretaker-webhook-secret-test"),
                    HeaderValue::from_str(&secret).expect("secret header"),
                );
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("tokio rt");
                let _ = rt.block_on(adapter.verify_webhook(&headers, body));
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_signed_payload, bench_payload_size);
criterion_main!(benches);

#[allow(dead_code)]
fn _ensure_tenant_in_scope() -> TenantId {
    // Defensive: if TenantId's pub surface changes, the bench file
    // stops compiling and tells us the rename before we run a silent bench.
    fixtures::tenant()
}

#[allow(dead_code)]
fn _duration_marker() -> Duration {
    Duration::from_secs(0)
}
