# roadrunner

The remote CI / build-runner backend for webfold. It is **a service plus client libraries**, not a
single library and not a drop-in executor.

**Service side**

- `bins/lore-runner` is the runner daemon (binary name unchanged). It polls a task queue on
  iotadb's durable workflow engine, runs each leased job in an executor (`executor-oci`,
  `executor-buildkit`) and reports a result.
- `crates/pipeline-intake` is the webhook -> build -> test -> deploy service (GitHub delivery in,
  jobs out to the runners).

**Client libraries** (what other repositories depend on, by git `branch = "main"` and not by path)

- `runner-protocol`: the typed job wire format: `JobSpec` (image, command, trust class, network
  policy, resource limits, a source pinned to an immutable 40-hex commit), `JobResult`,
  HMAC-signed envelopes.
- `lease-client-iotadb`: `IotadbLeaseClient::submit_job` / `await_result` against any iotadb RESP
  server (a `BLPOP` queue plus signed spec and result keys; at-most-once delivery, see its crate doc).
- `runner-core`: the `Executor` trait and the daemon lifecycle (only needed to write an executor).

A consumer builds a `JobSpec`, submits it, and awaits the `JobResult`. It never reimplements the
queue. The HMAC signing key is supplied by the deployment (environment or a secret store) and is
never written in a repository.

**Not here:** GitHub Actions / GitLab CI runner-registration protocols. A YAML importer that lowers
their workflows to `JobSpec`s is a separate, later layer. See `crates/runner-protocol/src/lib.rs`.

Nix build: `docs/NIX.md`. The flake still names the old build layer and the old git sources; see
that file before relying on it.
