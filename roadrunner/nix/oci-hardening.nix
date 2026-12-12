# Finite crate-level checks using the house Crane toolchain and vendored lock.
# The admitted launcher must supply the pinned craneLib/cargoVendorDir and immutable src.
# This is NOT a launcher, capacity admission, or a whole-workspace/daemon build.
{ craneLib, src, cargoVendorDir }:
let
  common = {
    inherit src cargoVendorDir;
    pname = "roadrunner-oci-hardening";
    version = "0.1.0";
    strictDeps = true;
    cargoExtraArgs = "--locked -p executor-oci -p runner-core --lib";
    CARGO_BUILD_JOBS = "2";
  };
  cargoArtifacts = craneLib.buildDepsOnly (common // { doCheck = false; });
  test = extra: craneLib.cargoTest (common // {
    inherit cargoArtifacts;
    cargoTestExtraArgs = extra;
  });
in {
  # Only the argv and reference modules. No Docker, checkout, server, or daemon tests.
  policy = test "docker_ -- --nocapture --test-threads=1";
  prepare = test "rejected_before_touching_docker -- --nocapture --test-threads=1";
  # Intentionally fails one inert argv assertion. The job must retain the raw
  # cargo exit (101), failed-test name and 0 passed/1 failed counts, not treat
  # arbitrary compilation/evaluation failure as a successful negative control.
  negative = test "negative_control_cap_drop_removal_must_fail -- --ignored --nocapture --test-threads=1";
}
