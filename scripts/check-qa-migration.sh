#!/usr/bin/env bash
# Applies migrations/*.sql to a throwaway PostgreSQL cluster (twice, to prove
# re-application is idempotent), then exercises every QA statement from
# caretaker-evidence's `qa_store::sql` and the database-level invariants
# (human-only decisions, final decisions, idempotent upserts, retention).
#
# Needs PostgreSQL server binaries (initdb, pg_ctl, psql). Runs as root by
# dropping to the `postgres` user for the server. Nothing outside a temp
# directory is touched and no credentials are used (trust auth on a unix
# socket inside that directory).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
pgbin="${PGBIN:-}"
if [ -z "$pgbin" ]; then
  if command -v pg_ctl >/dev/null 2>&1; then
    pgbin="$(dirname "$(command -v pg_ctl)")"
  else
    pgbin="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)"
  fi
fi
[ -x "$pgbin/initdb" ] || { echo "PostgreSQL binaries not found (set PGBIN)" >&2; exit 2; }

work="$(mktemp -d)"
as_pg=()
if [ "$(id -u)" = 0 ]; then
  chown postgres "$work"
  as_pg=(runuser -u postgres --)
fi
cleanup() {
  "${as_pg[@]}" "$pgbin/pg_ctl" -D "$work/data" -m immediate stop >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# 1. the statements, exactly as the Rust crate defines them
dump="${CARETAKER_QA_SQL_DUMP:-$work/qa-statements.sql}"
if [ -z "${CARETAKER_QA_SQL_DUMP:-}" ]; then
  ( cd "$root" && CARETAKER_DUMP_QA_SQL="$dump" cargo test -q -p caretaker-evidence --lib dump_statements_for_psql >/dev/null )
fi
[ -s "$dump" ] || { echo "no statements dumped" >&2; exit 2; }
chmod a+r "$dump"

# 2. a private cluster on a unix socket
"${as_pg[@]}" "$pgbin/initdb" -D "$work/data" -A trust -U postgres >/dev/null
"${as_pg[@]}" "$pgbin/pg_ctl" -D "$work/data" -o "-c listen_addresses='' -k $work" -w -l "$work/pg.log" start >/dev/null
psql_run() { "${as_pg[@]}" "$pgbin/psql" -X -q -v ON_ERROR_STOP=1 -h "$work" -U postgres "$@"; }
psql_run -d postgres -c 'CREATE DATABASE caretaker_test' >/dev/null

# 3. migrations, applied twice
for pass in 1 2; do
  for m in "$root"/migrations/*.sql; do
    psql_run -d caretaker_test -f "$m" >/dev/null
  done
  echo "migrations applied (pass $pass)"
done

# 4. smoke test
cp "$root/scripts/qa-migration-smoke.sql" "$work/smoke.sql"
chmod a+r "$work/smoke.sql"
( cat "$dump"; cat "$work/smoke.sql" ) > "$work/all.sql"
chmod a+r "$work/all.sql"
psql_run -d caretaker_test -f "$work/all.sql"
echo "QA migration smoke test passed"
