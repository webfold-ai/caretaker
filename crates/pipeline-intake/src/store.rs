//! In-memory run records. A restart forgets in-flight runs: the edge's release journal is the
//! durable record of what is *live*; this is only the progress of runs that are still moving.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Utc};
use saga_pipeline::intake::RunRequest;
use saga_pipeline::run::{PipelineRun, Stage};

/// One line of a run's log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub at: DateTime<Utc>,
    pub stage: Option<Stage>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct RunRecord {
    pub id: String,
    pub req: RunRequest,
    pub run: PipelineRun,
    pub log: Vec<LogLine>,
    /// `repo@sha256:...` once the build has produced it.
    pub image: Option<String>,
    /// The hostname the staging deployment is served on (production runs).
    pub staging_hostname: String,
}

/// Cap on remembered runs; the oldest finished ones are dropped first.
const MAX_RUNS: usize = 512;

#[derive(Default)]
struct Inner {
    runs: BTreeMap<String, RunRecord>,
    order: VecDeque<String>,
}

#[derive(Clone, Default)]
pub struct RunStore {
    inner: Arc<Mutex<Inner>>,
}

impl RunStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn insert(&self, rec: RunRecord) {
        let mut g = self.lock();
        g.order.push_back(rec.id.clone());
        g.runs.insert(rec.id.clone(), rec);
        while g.runs.len() > MAX_RUNS {
            // Drop the oldest finished run; if none are finished, stop (never drop a live run).
            let victim = g
                .order
                .iter()
                .position(|id| g.runs.get(id).is_none_or(|r| r.run.is_finished()));
            match victim {
                Some(i) => {
                    if let Some(id) = g.order.remove(i) {
                        g.runs.remove(&id);
                    }
                }
                None => break,
            }
        }
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<RunRecord> {
        self.lock().runs.get(id).cloned()
    }

    /// Mutate a record under the lock. Returns `None` if the run is unknown.
    pub fn update<R>(&self, id: &str, f: impl FnOnce(&mut RunRecord) -> R) -> Option<R> {
        self.lock().runs.get_mut(id).map(f)
    }

    pub fn log(&self, id: &str, stage: Option<Stage>, message: impl Into<String>) {
        let message = message.into();
        self.update(id, |r| {
            r.log.push(LogLine {
                at: Utc::now(),
                stage,
                message,
            })
        });
    }

    /// Cancel every unfinished run matching `pred`, logging `why`. Returns their ids.
    pub fn cancel_where(&self, pred: impl Fn(&RunRecord) -> bool, why: &str) -> Vec<String> {
        let mut g = self.lock();
        let mut ids = Vec::new();
        for rec in g.runs.values_mut() {
            if !rec.run.is_finished() && pred(rec) {
                rec.run.cancel();
                rec.log.push(LogLine {
                    at: Utc::now(),
                    stage: None,
                    message: why.to_string(),
                });
                ids.push(rec.id.clone());
            }
        }
        ids
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().runs.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
