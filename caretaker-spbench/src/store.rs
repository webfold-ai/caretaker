//! Run store: one JSON file per run under `<db>/runs/run_<id>.json`, one per test verdict under
//! `<db>/tests/test_<id>.json`.
//!
//! The layout and the record shape (`run.results.results[0].{mean,stddev,n,times,...}`) are the contract
//! `benchmarks/spbench_evidence.sh` reads, so the file names and keys are unchanged from the imported spbench.
//! The database directory comes from `SPBENCH_DB`, then `SANG_CODSPEED_DB` (the old name), then `~/.spbench/db`.

use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// A directory of run and test records.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

/// Replace everything but `[A-Za-z0-9._-]` so an id can never leave the directory (`:` becomes `_`).
fn file_stem(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>) -> Self {
        Store { dir: dir.into() }
    }

    pub fn from_env() -> Self {
        let dir = std::env::var_os("SPBENCH_DB")
            .or_else(|| std::env::var_os("SANG_CODSPEED_DB"))
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                home.join(".spbench").join("db")
            });
        Store { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn put(&self, kind: &str, id: &str, v: &Value) -> io::Result<()> {
        let d = self.dir.join(format!("{kind}s"));
        std::fs::create_dir_all(&d)?;
        std::fs::write(
            d.join(format!("{kind}_{}.json", file_stem(id))),
            serde_json::to_vec_pretty(v)?,
        )
    }

    fn get(&self, kind: &str, id: &str) -> Option<Value> {
        let id = id.strip_prefix(&format!("{kind}:")).unwrap_or(id);
        let text = std::fs::read_to_string(
            self.dir
                .join(format!("{kind}s"))
                .join(format!("{kind}_{}.json", file_stem(id))),
        )
        .ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Every record of a kind, oldest first by `timestamp` (then run id).
    fn all(&self, kind: &str) -> Vec<Value> {
        let Ok(rd) = std::fs::read_dir(self.dir.join(format!("{kind}s"))) else {
            return vec![];
        };
        let mut v: Vec<Value> = rd
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
            .filter_map(|e| serde_json::from_str(&std::fs::read_to_string(e.path()).ok()?).ok())
            .collect();
        v.sort_by(|a, b| {
            let key = |x: &Value| {
                (
                    x["timestamp"].as_str().unwrap_or_default().to_owned(),
                    x["run_id"].as_str().unwrap_or_default().to_owned(),
                )
            };
            key(a).cmp(&key(b))
        });
        v
    }

    pub fn put_run(&self, id: &str, v: &Value) -> io::Result<()> {
        self.put("run", id, v)
    }
    pub fn get_run(&self, id: &str) -> Option<Value> {
        self.get("run", id)
    }
    pub fn runs(&self) -> Vec<Value> {
        self.all("run")
    }
    pub fn put_test(&self, id: &str, v: &Value) -> io::Result<()> {
        self.put("test", id, v)
    }
    pub fn tests(&self) -> Vec<Value> {
        self.all("test")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trip_with_the_filename_contract_the_evidence_script_reads() {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().to_path_buf();
        let s = Store::open(&dir);
        s.put_run(
            "abc123:42",
            &json!({"run_id": "abc123:42", "timestamp": "2026-01-01T00:00:00Z"}),
        )
        .unwrap();
        assert!(
            dir.join("runs/run_abc123_42.json").is_file(),
            "spbench_evidence.sh reads runs/run_<id with : as _>.json"
        );
        assert_eq!(s.get_run("abc123:42").unwrap()["run_id"], "abc123:42");
        assert_eq!(
            s.get_run("run:abc123:42").unwrap()["run_id"],
            "abc123:42",
            "the old `run:` key prefix still resolves"
        );
        assert!(s.get_run("nope").is_none());
    }

    #[test]
    fn ids_cannot_escape_the_directory_and_listing_is_oldest_first() {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("db");
        let s = Store::open(&dir);
        s.put_run("../../evil", &json!({"run_id": "b", "timestamp": "2026-02-01"}))
            .unwrap();
        s.put_run("a", &json!({"run_id": "a", "timestamp": "2026-01-01"}))
            .unwrap();
        assert!(
            !td.path().join("evil.json").exists() && !td.path().parent().unwrap().join("evil.json").exists()
        );
        let ids: Vec<_> = s
            .runs()
            .iter()
            .map(|r| r["run_id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids, ["a", "b"]);
    }
}
