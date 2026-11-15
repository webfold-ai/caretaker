# Security policy

## Report a vulnerability

Email **security@ptyktos.com** to report a suspected vulnerability. Do not
open a public issue for an unpatched vulnerability. Include the affected
version or commit, impact, and steps to reproduce.

Once GitHub private vulnerability reporting is enabled in repository
settings, reports can also be submitted through
[GitHub Security Advisories](https://github.com/Ptyktos/spbench/security/advisories/new).

## Supported versions

Pre-1.0; only the latest `main` is supported.

## Security-relevant behavior

spbench drives persona-defined benchmark runs against a model under test,
using webfold to issue CDP (Chrome DevTools Protocol) tasks. That means a
benchmark run can execute arbitrary browser navigation/interaction defined
by whatever persona and task set you configure — treat persona/task
definitions with the same trust level as executable code, and do not run
untrusted persona definitions against a browser session that has access to
credentials or sensitive state.

The webfold-driven browser session and any model endpoint spbench targets
are the outbound network surface; benchmark output is not sanitized as
though it came from an untrusted source before being logged or persisted.

## Dependency and release security

Rust dependencies are recorded in `Cargo.lock`. Pull requests and scheduled
workflows run RustSec advisory checks (`cargo audit`), cargo-deny policy
checks, and CycloneDX SBOM generation — all three are blocking gates in CI.
