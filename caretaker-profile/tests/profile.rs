//! Exact frame contents with a manual clock, plus the HTTP viewer end to end.

use std::sync::Arc;

use caretaker_profile::{viewer, ManualClock, Profiler};

fn manual() -> (Profiler, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::default());
    (Profiler::with_clock(clock.clone(), 4), clock)
}

/// main: a[0..100] { b[10..40], b[50..70], c[70..90] }
fn record_a_b_b_c(p: &Profiler, c: &ManualClock) {
    let a = p.scope("a");
    c.advance(10);
    {
        let _b = p.scope("b");
        c.advance(30);
    }
    c.advance(10);
    {
        let _b = p.scope("b");
        c.advance(20);
    }
    {
        let _c = p.scope("c");
        c.advance(20);
    }
    c.advance(10);
    drop(a);
}

#[test]
fn nested_scopes_merge_siblings_and_account_self_time() {
    let (p, c) = manual();
    record_a_b_b_c(&p, &c);
    let f = p.new_frame();
    assert_eq!((f.index, f.start_ns, f.end_ns), (0, 0, 100));
    let trees = f.trees();
    assert_eq!(trees.len(), 1);
    let a = &trees[0].roots[0];
    assert_eq!((a.name, a.count, a.total_ns, a.self_ns), ("a", 1, 100, 30));
    let b = &a.children[0];
    assert_eq!(
        (b.name, b.count, b.total_ns, b.self_ns),
        ("b", 2, 50, 50),
        "two b scopes merge into one node"
    );
    let cc = &a.children[1];
    assert_eq!((cc.name, cc.total_ns), ("c", 20));
}

#[test]
fn folded_stacks_are_exact() {
    let (p, c) = manual();
    record_a_b_b_c(&p, &c);
    let f = p.new_frame();
    let thread = &f.threads[0].thread;
    assert_eq!(
        f.folded(),
        format!("{thread};a 30\n{thread};a;b 50\n{thread};a;c 20\n")
    );
}

#[test]
fn flamegraph_svg_has_a_rect_per_merged_node_with_proportional_width() {
    let (p, c) = manual();
    record_a_b_b_c(&p, &c);
    let svg = p.new_frame().flamegraph_svg();
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("<title>a (100 ns, 1 call)</title>"));
    assert!(svg.contains("<title>b (50 ns, 2 calls)</title>"));
    // a spans the full 1200 px lane, b is half of it, c a fifth.
    assert!(
        svg.contains(r#"width="1200.00""#)
            && svg.contains(r#"width="600.00""#)
            && svg.contains(r#"width="240.00""#),
        "{svg}"
    );
}

#[test]
fn threads_are_collected_separately_and_frames_do_not_leak_into_each_other() {
    let (p, c) = manual();
    let p2 = p.clone();
    let c2 = Arc::clone(&c);
    std::thread::Builder::new()
        .name("worker".into())
        .spawn(move || {
            let _s = p2.scope("work");
            c2.advance(5);
        })
        .unwrap()
        .join()
        .unwrap();
    {
        let _s = p.scope("main-work");
        c.advance(7);
    }
    let f0 = p.new_frame();
    let names: Vec<&str> = f0.threads.iter().map(|t| t.scopes[0].name).collect();
    assert_eq!(f0.threads.len(), 2);
    assert!(
        names.contains(&"work") && names.contains(&"main-work"),
        "{names:?}"
    );
    assert!(f0.threads.iter().any(|t| t.thread == "worker"));
    // Nothing recorded since: the next frame is empty, not a repeat.
    assert!(p.new_frame().threads.is_empty());
}

#[test]
fn disabled_profiler_records_nothing_and_ring_keeps_the_last_frames() {
    let (p, c) = manual();
    p.set_enabled(false);
    {
        let _s = p.scope("ignored");
        c.advance(1);
    }
    assert!(p.new_frame().threads.is_empty());
    p.set_enabled(true);
    for _ in 0..6 {
        let _s = p.scope("x");
        c.advance(1);
        drop(_s);
        p.new_frame();
    }
    let kept: Vec<u64> = p.frames().iter().map(|f| f.index).collect();
    assert_eq!(kept, [3, 4, 5, 6], "ring of 4 keeps the newest");
    assert!(p.frame(0).is_none());
}

#[test]
fn global_macros_record_into_the_global_profiler() {
    fn instrumented() {
        caretaker_profile::profile_function!();
        caretaker_profile::profile_scope!("inner");
    }
    instrumented();
    let f = caretaker_profile::Profiler::global().new_frame();
    let names: Vec<&str> = f
        .threads
        .iter()
        .flat_map(|t| t.scopes.iter().map(|s| s.name))
        .collect();
    assert!(names.iter().any(|n| n.ends_with("instrumented")), "{names:?}");
    assert!(names.contains(&"inner"));
    assert!(f
        .threads
        .iter()
        .flat_map(|t| &t.scopes)
        .all(|s| s.location.contains("profile.rs:")));
}

#[tokio::test]
async fn viewer_serves_frames_folded_stacks_and_svg_over_http() {
    let (p, c) = manual();
    record_a_b_b_c(&p, &c);
    p.new_frame();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(viewer::serve(p, listener));
    let http = reqwest::Client::new();

    let list: serde_json::Value = http
        .get(format!("{base}/api/frames"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["frames"][0]["scopes"], 4);
    let latest: serde_json::Value = http
        .get(format!("{base}/api/frames/latest"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(latest["threads"][0]["tree"][0]["children"][0]["count"], 2);
    let svg = http
        .get(format!("{base}/api/frames/0/flamegraph.svg"))
        .send()
        .await
        .unwrap();
    assert_eq!(svg.headers()["content-type"], "image/svg+xml");
    assert!(svg
        .text()
        .await
        .unwrap()
        .contains("<title>c (20 ns, 1 call)</title>"));
    assert!(http
        .get(format!("{base}/api/frames/0/folded"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .contains(";a;b 50"));
    assert_eq!(
        http.get(format!("{base}/api/frames/99"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.get(format!("{base}/api/frames/nope"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert!(http
        .get(format!("{base}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .contains("caretaker-profile"));
}
