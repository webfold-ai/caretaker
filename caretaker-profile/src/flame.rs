//! Merged scope trees, folded stacks and SVG flamegraphs.

use std::fmt::Write;

use serde_json::{json, Value};

use crate::profiler::{FrameData, ScopeRecord, ThreadFrame};

/// A node of the merged tree: every sibling scope with the same name is one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeNode {
    pub name: &'static str,
    /// How many scopes were merged into this node.
    pub count: u64,
    /// Summed duration including children.
    pub total_ns: u64,
    /// `total_ns` minus the children's totals.
    pub self_ns: u64,
    pub children: Vec<ScopeNode>,
}

/// One thread's merged tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadTree {
    pub thread: String,
    pub roots: Vec<ScopeNode>,
}

impl ScopeNode {
    fn new(r: &ScopeRecord) -> Self {
        ScopeNode {
            name: r.name,
            count: 1,
            total_ns: r.end_ns - r.start_ns,
            self_ns: 0,
            children: vec![],
        }
    }

    fn absorb(&mut self, other: ScopeNode) {
        self.count += other.count;
        self.total_ns += other.total_ns;
        for c in other.children {
            push_merged(&mut self.children, c);
        }
    }

    fn finish(&mut self) {
        for c in &mut self.children {
            c.finish();
        }
        let kids: u64 = self.children.iter().map(|c| c.total_ns).sum();
        self.self_ns = self.total_ns.saturating_sub(kids);
    }
}

/// Add `node` to `siblings`, merging into the existing node of the same name.
fn push_merged(siblings: &mut Vec<ScopeNode>, node: ScopeNode) {
    match siblings.iter_mut().find(|s| s.name == node.name) {
        Some(existing) => existing.absorb(node),
        None => siblings.push(node),
    }
}

impl ThreadFrame {
    /// Rebuild the nesting from `(start, depth)` order and merge same-named siblings (puffin's "merge scopes").
    pub fn tree(&self) -> ThreadTree {
        let mut recs: Vec<&ScopeRecord> = self.scopes.iter().collect();
        recs.sort_by_key(|r| (r.start_ns, r.depth));
        // `path[d]` is the open (unmerged) node at depth d; a node closes into its parent when a shallower or
        // equal-depth record starts.
        let mut roots: Vec<ScopeNode> = Vec::new();
        let mut path: Vec<ScopeNode> = Vec::new();
        let close_to = |path: &mut Vec<ScopeNode>, roots: &mut Vec<ScopeNode>, depth: usize| {
            while path.len() > depth {
                let Some(done) = path.pop() else { break };
                match path.last_mut() {
                    Some(parent) => push_merged(&mut parent.children, done),
                    None => push_merged(roots, done),
                }
            }
        };
        for r in recs {
            let d = r.depth as usize;
            let keep = d.min(path.len());
            close_to(&mut path, &mut roots, keep);
            path.push(ScopeNode::new(r));
        }
        close_to(&mut path, &mut roots, 0);
        for r in &mut roots {
            r.finish();
        }
        ThreadTree {
            thread: self.thread.clone(),
            roots,
        }
    }
}

impl FrameData {
    /// Merged trees, one per thread.
    pub fn trees(&self) -> Vec<ThreadTree> {
        self.threads.iter().map(ThreadFrame::tree).collect()
    }

    /// Brendan Gregg folded stacks: `thread;a;b <self_ns>` per line, the input `flamegraph.pl` and `inferno` take.
    pub fn folded(&self) -> String {
        fn walk(out: &mut String, prefix: &str, n: &ScopeNode) {
            let path = format!("{prefix};{}", n.name);
            if n.self_ns > 0 {
                let _ = writeln!(out, "{path} {}", n.self_ns);
            }
            for c in &n.children {
                walk(out, &path, c);
            }
        }
        let mut out = String::new();
        for t in self.trees() {
            for r in &t.roots {
                walk(&mut out, &t.thread, r);
            }
        }
        out
    }

    /// The frame as JSON: bounds, and per thread the raw scope records and the merged tree.
    pub fn to_json(&self) -> Value {
        fn node(n: &ScopeNode) -> Value {
            json!({"name": n.name, "count": n.count, "total_ns": n.total_ns, "self_ns": n.self_ns, "children": n.children.iter().map(node).collect::<Vec<_>>()})
        }
        json!({
            "index": self.index, "start_ns": self.start_ns, "end_ns": self.end_ns,
            "threads": self.threads.iter().map(|t| json!({
                "thread": t.thread,
                "scopes": t.scopes.iter().map(|s| json!({"name": s.name, "location": s.location, "start_ns": s.start_ns, "end_ns": s.end_ns, "depth": s.depth})).collect::<Vec<_>>(),
                "tree": t.tree().roots.iter().map(node).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })
    }

    /// A self-contained SVG flamegraph: one lane group per thread, width proportional to time.
    pub fn flamegraph_svg(&self) -> String {
        const W: f64 = 1200.0;
        const ROW: f64 = 18.0;
        let trees = self.trees();
        let mut body = String::new();
        let mut y = 0.0;
        for t in &trees {
            let total: u64 = t.roots.iter().map(|r| r.total_ns).sum::<u64>().max(1);
            let _ = writeln!(
                body,
                r##"<text x="4" y="{:.0}" font-size="12" fill="#222">{}</text>"##,
                y + 12.0,
                esc(&t.thread)
            );
            y += ROW;
            let depth = max_depth(&t.roots);
            fn draw(body: &mut String, n: &ScopeNode, x: f64, y0: f64, depth: usize, total: u64) {
                let w = n.total_ns as f64 / total as f64 * W;
                let y = y0 + depth as f64 * ROW;
                let _ = writeln!(
                    body,
                    r##"<g><title>{} ({} ns, {} call{})</title><rect x="{x:.2}" y="{y:.2}" width="{w:.2}" height="{:.0}" fill="{}" stroke="#fff"/><text x="{:.2}" y="{:.2}" font-size="11" clip-path="inset(0)">{}</text></g>"##,
                    esc(n.name),
                    n.total_ns,
                    n.count,
                    if n.count == 1 { "" } else { "s" },
                    ROW - 1.0,
                    colour(n.name),
                    x + 3.0,
                    y + 12.0,
                    if w > 40.0 { esc(n.name) } else { String::new() }
                );
                let mut cx = x;
                for c in &n.children {
                    draw(body, c, cx, y0, depth + 1, total);
                    cx += c.total_ns as f64 / total as f64 * W;
                }
            }
            let mut x = 0.0;
            for r in &t.roots {
                draw(&mut body, r, x, y, 0, total);
                x += r.total_ns as f64 / total as f64 * W;
            }
            y += (depth as f64 + 1.0) * ROW + 6.0;
        }
        format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{:.0}" font-family="monospace"><rect width="100%" height="100%" fill="#fafafa"/>{body}</svg>"##,
            y.max(ROW)
        )
    }
}

fn max_depth(nodes: &[ScopeNode]) -> usize {
    nodes
        .iter()
        .map(|n| 1 + max_depth(&n.children))
        .max()
        .unwrap_or(0)
        .saturating_sub(1)
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A stable warm colour per name.
fn colour(name: &str) -> String {
    let h = name
        .bytes()
        .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)));
    format!("hsl({}, 70%, {}%)", 10 + h % 40, 55 + (h / 40) % 15)
}
