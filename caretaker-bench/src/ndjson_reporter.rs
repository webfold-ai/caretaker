//! NDJSON reporter — every measurement becomes one JSON line.
//!
//! Webfold's `sang-codspeed` / `spbench` ingest NDJSON. We don't want a
//! hard dependency on those crates for `cargo bench` runs that should stay
//! hermetic, so we just write to stdout in the shape they expect.
//!
//! Schema (one line per measurement):
//!
//! ```json
//! {"bench":"webhook_receive","variant":"signed_valid","n":1024,"ns_per_op":12345,"p50_ns":...}
//! ```

#![allow(dead_code)]

use std::io::Write;
use std::time::Duration;

/// A single timed measurement.
#[derive(Debug, Clone)]
pub struct Measurement {
    pub bench: &'static str,
    pub variant: &'static str,
    pub n: u64,
    pub elapsed: Duration,
    pub p50: Duration,
}

impl Measurement {
    pub fn ns_per_op(&self) -> u64 {
        let ns = self.elapsed.as_nanos() as u64;
        ns.checked_div(self.n).unwrap_or(0)
    }

    /// Write the measurement as one JSON line.
    pub fn write_ndjson<W: Write>(&self, w: &mut W) -> std::io::Result<()> {
        let ns_per_op = self.ns_per_op();
        let p50_ns = self.p50.as_nanos() as u64;
        writeln!(
            w,
            r#"{{"bench":"{}","variant":"{}","n":{},"ns_per_op":{ns_per_op},"p50_ns":{p50_ns}}}"#,
            self.bench, self.variant, self.n,
        )
    }
}

/// Print all measurements in `m` as NDJSON lines to stdout.
pub fn report(m: &[Measurement]) {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for measurement in m {
        let _ = measurement.write_ndjson(&mut out);
    }
}
