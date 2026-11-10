//! Embeds the wall-clock time of the build. This is exactly the class of defect the
//! reproducibility gate (two builds, same hash) exists to catch.
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    println!("cargo:rustc-env=CANARY_BUILD_TIME={nanos}");
}
