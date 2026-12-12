import Lake
open Lake DSL

-- The fleet-lease proofs workspace. The extracted code imports the
-- Aeneas library (`import Aeneas`), so building `Extracted.lean` or
-- `Theorems.lean` requires a local Aeneas + Mathlib build. The path is
-- overridable via the `AENEAS_LEAN_PATH` environment variable; the
-- default is the prebuilt tree on the build box
-- (`/usr/local/lib/aeneas-lean`, 1705 jobs,
-- BUILD_DONE=0, Lean v4.31.0). Set the env var to any other checkout
-- of Aeneas at commit 44601605 with its `.lake` build present.
def aeneasPath : String := run_io
  return (← IO.getEnv "AENEAS_LEAN_PATH").getD
    "/usr/local/lib/aeneas-lean"

require «aeneas» from aeneasPath

package «fleet-lease-proofs» where
  preferReleaseBuild := true
  leanOptions := #[
    { name := `autoImplicit, value := false },
    { name := `warningAsError, value := true }
  ]

@[default_target]
lean_lib «FleetLeaseProofs» where
  roots := #[`Extracted, `VecMap, `Theorems, `ExtractedLog, `LogTheorems]