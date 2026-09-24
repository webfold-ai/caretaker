//! `bench_redact` — the secret-redaction layer's throughput.
//!
//! The redact helpers are on every logging path: every Debug impl that
//! touches a token, every tracing field formatter, every JSON-line dump.
//! The bench pins the cost so a regression in `redact_token` doesn't
//! silently add a 10µs overhead to every log line.
//!
//! Floor: < 200ns per redact_token call (string slice + a few copies).
//! Floor: < 1µs per redact_event_fields call (BTreeMap walk).

use criterion::{criterion_group, criterion_main, Criterion};

use caretaker_domain::redact::{redact_bearer, redact_event_fields, redact_optional_token, redact_token};

fn bench_redact_token(c: &mut Criterion) {
    let mut group = c.benchmark_group("redact_token");
    let samples = [
        ("short_8B", "abcdefgh".to_string()),
        ("medium_32B", "ghp_1234567890abcdefghijklmnopqrstuv".to_string()),
        ("long_128B", "a".repeat(128)),
        ("empty", String::new()),
    ];
    for (label, secret) in samples {
        group.bench_with_input(label, &secret, |b, secret| b.iter(|| redact_token(secret)));
    }
    group.finish();
}

fn bench_redact_optional_token(c: &mut Criterion) {
    let mut group = c.benchmark_group("redact_optional_token");
    let some_short = Some("ghp_short".to_string());
    let some_long = Some("a".repeat(128));
    let empty = Some(String::new());
    group.bench_function("some_short", |b| b.iter(|| redact_optional_token(&some_short)));
    group.bench_function("some_long", |b| b.iter(|| redact_optional_token(&some_long)));
    group.bench_function("some_empty", |b| b.iter(|| redact_optional_token(&empty)));
    group.bench_function("none", |b| {
        let none: Option<String> = None;
        b.iter(|| redact_optional_token(&none))
    });
    group.finish();
}

fn bench_redact_bearer(c: &mut Criterion) {
    let mut group = c.benchmark_group("redact_bearer");
    group.bench_function("bearer_long", |b| {
        let h = format!("Bearer ghp_{}", "a".repeat(64));
        b.iter(|| redact_bearer(&h))
    });
    group.bench_function("plain_token", |b| {
        let h = "ghp_1234567890".to_string();
        b.iter(|| redact_bearer(&h))
    });
    group.finish();
}

fn bench_redact_event_fields(c: &mut Criterion) {
    let mut group = c.benchmark_group("redact_event_fields");
    let make_fields = |n: usize| -> std::collections::BTreeMap<String, String> {
        let mut m = std::collections::BTreeMap::new();
        for i in 0..n {
            let key = format!("field_{i}");
            let value = if i % 3 == 0 {
                format!("ghp_token_{}", "a".repeat(32))
            } else {
                format!("value_{i}")
            };
            m.insert(key, value);
        }
        m
    };
    group.bench_function("5_fields", |b| {
        let mut fields = make_fields(5);
        b.iter(|| {
            redact_event_fields(&mut fields);
        })
    });
    group.bench_function("50_fields", |b| {
        let mut fields = make_fields(50);
        b.iter(|| {
            redact_event_fields(&mut fields);
        })
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_redact_token,
    bench_redact_optional_token,
    bench_redact_bearer,
    bench_redact_event_fields
);
criterion_main!(benches);
