# Invokr scheduling

`vendor/invokr` is the Apache-2.0 upstream source from
`juspay/invokr` at commit `3bd7ed34e3ebfe9f0681ebc11d59ab49f8443e33`.
The upstream archive's local environment example files and GitHub workflow
files are omitted. `LICENSE` and `NOTICE` are retained. The vendored server
is a separate Rust workspace and is excluded from caretaker's workspace build.

Invokr runs against PostgreSQL with `pg_cron`. Its API and worker must be
deployed together. Caretaker calls its documented HTTP API to create CRON
jobs; this avoids the generated Rust SDK's newer Smithy dependency versions,
which exceed caretaker's Rust 1.89 toolchain.

Register an HTTP endpoint in the Invokr organization/workspace for each job
name before scheduling:

| Job | Invokr endpoint name | UTC CRON |
| --- | --- | --- |
| Dependabot run | `caretaker-dependabot-run-<repository_id>` | `0 2 * * *` |
| Mirror sync | `caretaker-mirror-sync-<repository_id>` | `*/15 * * * *` |
| Security scan | `caretaker-security-scan-<repository_id>` | `0 3 * * *` |

The endpoint URL must point to an authorized caretaker job handler. Invokr
sends `repository_id` and `kind` in the job input. Endpoint setup and execution
handlers are deployment responsibilities; this change registers durable,
idempotent schedules but does not start Invokr or create a handler. The
idempotency key is stable per repository and job kind, so repeating the
registration command does not create another CRON job.

Run `caretakerd schedule --repository-id repo_<id>` with
`CARETAKER_INVOKR_URL`, `CARETAKER_INVOKR_TOKEN`,
`CARETAKER_INVOKR_ORG_ID`, and `CARETAKER_INVOKR_WORKSPACE_ID` set in the
service environment. Keep the token in the platform's secret store.
