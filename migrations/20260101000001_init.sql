-- 20260101000001_init.sql
-- Initial schema for caretaker.
-- Phase 1 implements the durable substrate; tenant-specific extensions
-- land in later migrations.

CREATE TABLE IF NOT EXISTS tenants (
    id              TEXT PRIMARY KEY NOT NULL,
    display_name    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS forges (
    id                          TEXT PRIMARY KEY NOT NULL,
    tenant_id                   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    provider_kind               TEXT NOT NULL,
    instance                    TEXT NOT NULL,
    base_url                    TEXT NOT NULL,
    credential_ref              TEXT NOT NULL,
    webhook_secret_ref          TEXT,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, provider_kind, instance)
);

CREATE TABLE IF NOT EXISTS forge_installations (
    id              TEXT PRIMARY KEY NOT NULL,
    forge_id        TEXT NOT NULL REFERENCES forges(id) ON DELETE CASCADE,
    native_id       TEXT NOT NULL,
    namespace       TEXT NOT NULL,
    name            TEXT NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    synced_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (forge_id, native_id)
);

CREATE TABLE IF NOT EXISTS repositories (
    id                          TEXT PRIMARY KEY NOT NULL,
    tenant_id                   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    forge_id                    TEXT NOT NULL REFERENCES forges(id) ON DELETE CASCADE,
    namespace                   TEXT NOT NULL,
    name                        TEXT NOT NULL,
    default_branch              TEXT NOT NULL,
    canonical_uri               TEXT NOT NULL,
    classification              JSONB NOT NULL,
    ownership                   JSONB NOT NULL,
    policy_bundle               JSONB NOT NULL,
    lifecycle_state             TEXT NOT NULL,
    enroll_mode                 TEXT NOT NULL,
    head_sha                    TEXT,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_synced_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (forge_id, namespace, name)
);

CREATE TABLE IF NOT EXISTS policies (
    id                  TEXT PRIMARY KEY NOT NULL,
    tenant_id           TEXT NOT NULL,
    source              TEXT NOT NULL,
    schema              TEXT NOT NULL,
    raw_toml            TEXT NOT NULL,
    parsed              JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS changes (
    id                  TEXT PRIMARY KEY NOT NULL,
    tenant_id           TEXT NOT NULL,
    repository_id       TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    provider_kind       TEXT NOT NULL,
    native_change_id    TEXT NOT NULL,
    kind                TEXT NOT NULL,
    origin              TEXT NOT NULL,
    source_branch       TEXT NOT NULL,
    source_head_sha     TEXT NOT NULL,
    target_branch       TEXT NOT NULL,
    base_sha            TEXT NOT NULL,
    lifecycle_state     TEXT NOT NULL,
    merge_state         JSONB NOT NULL,
    review_state        TEXT NOT NULL,
    policy_state        JSONB NOT NULL,
    labels              JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    plan_id             TEXT,
    policy_revision     TEXT,
    revision            BIGINT NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider_kind, repository_id, native_change_id)
);

CREATE TABLE IF NOT EXISTS change_dependencies (
    upstream_change_id  TEXT NOT NULL REFERENCES changes(id) ON DELETE CASCADE,
    downstream_change_id TEXT NOT NULL REFERENCES changes(id) ON DELETE CASCADE,
    relationship        TEXT NOT NULL,
    required_state      TEXT NOT NULL,
    PRIMARY KEY (upstream_change_id, downstream_change_id, relationship)
);

CREATE TABLE IF NOT EXISTS evaluation_subjects (
    id                  TEXT PRIMARY KEY NOT NULL,
    repository_id       TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    head_sha            TEXT NOT NULL,
    base_sha            TEXT NOT NULL,
    patch_id            TEXT NOT NULL,
    policy_digest       TEXT NOT NULL,
    profile_digest      TEXT NOT NULL,
    environment         TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (repository_id, head_sha, base_sha, patch_id, policy_digest, profile_digest)
);

CREATE TABLE IF NOT EXISTS evidence (
    id                  TEXT PRIMARY KEY NOT NULL,
    repository_id       TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    subject_id          TEXT REFERENCES evaluation_subjects(id) ON DELETE CASCADE,
    change_id           TEXT REFERENCES changes(id) ON DELETE SET NULL,
    profile_id          TEXT NOT NULL,
    kind                TEXT NOT NULL,
    status              TEXT NOT NULL,
    conclusion          TEXT,
    summary             TEXT NOT NULL,
    artifacts           JSONB NOT NULL DEFAULT '[]'::jsonb,
    producer_name       TEXT NOT NULL,
    producer_version    TEXT,
    producer_config_digest TEXT,
    started_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at        TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS merge_candidates (
    id                          TEXT PRIMARY KEY NOT NULL,
    repository_id               TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    target_sha                  TEXT NOT NULL,
    candidate_sha               TEXT,
    ordered_change_ids          JSONB NOT NULL,
    strategy                    TEXT NOT NULL,
    evaluation_profile_id       TEXT NOT NULL,
    policy_digest               TEXT NOT NULL,
    state                       TEXT NOT NULL,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at                TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS merge_attempts (
    id                  TEXT PRIMARY KEY NOT NULL,
    candidate_id        TEXT NOT NULL REFERENCES merge_candidates(id) ON DELETE CASCADE,
    change_id           TEXT NOT NULL REFERENCES changes(id) ON DELETE CASCADE,
    attempted_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    method              TEXT NOT NULL,
    target_sha_at_attempt TEXT NOT NULL,
    candidate_sha       TEXT NOT NULL,
    outcome             TEXT NOT NULL,
    error_detail        TEXT
);

CREATE TABLE IF NOT EXISTS exceptions (
    id                  TEXT PRIMARY KEY NOT NULL,
    repository_id       TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    dependency_name     TEXT NOT NULL,
    version_constraint  TEXT NOT NULL,
    reason              TEXT NOT NULL,
    ticket              TEXT,
    granted_by          TEXT NOT NULL,
    granted_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL,
    state               TEXT NOT NULL DEFAULT 'active'
);

CREATE TABLE IF NOT EXISTS events (
    event_id            TEXT PRIMARY KEY NOT NULL,
    aggregate_id        TEXT NOT NULL,
    sequence            BIGINT NOT NULL,
    kind                TEXT NOT NULL,
    occurred_at         TIMESTAMPTZ NOT NULL,
    received_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor               TEXT NOT NULL,
    causation_id        TEXT,
    correlation_id      TEXT,
    source_kind         TEXT NOT NULL,
    provider_event      TEXT,
    delivery_id         TEXT,
    payload_digest      TEXT NOT NULL,
    payload             JSONB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_aggregate ON events (aggregate_id, sequence);
CREATE INDEX IF NOT EXISTS idx_events_kind_time ON events (kind, occurred_at DESC);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    delivery_id     TEXT PRIMARY KEY,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_kind      TEXT NOT NULL,
    source_kind     TEXT NOT NULL,
    signature_ok    BOOLEAN NOT NULL,
    body_sha256     TEXT NOT NULL,
    raw_payload     JSONB,
    parsed_event_id TEXT
);

CREATE TABLE IF NOT EXISTS commands (
    id              TEXT PRIMARY KEY NOT NULL,
    aggregate_id    TEXT NOT NULL,
    actor           TEXT NOT NULL,
    body            JSONB NOT NULL,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status          TEXT NOT NULL,
    last_error      TEXT
);

CREATE TABLE IF NOT EXISTS command_attempts (
    command_id      TEXT NOT NULL REFERENCES commands(id) ON DELETE CASCADE,
    attempt         BIGINT NOT NULL,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at        TIMESTAMPTZ,
    outcome         TEXT NOT NULL,
    error_detail    TEXT,
    PRIMARY KEY (command_id, attempt)
);

CREATE TABLE IF NOT EXISTS reconciliation_runs (
    id              TEXT PRIMARY KEY NOT NULL,
    repository_id   TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at        TIMESTAMPTZ,
    found_changes   BOOLEAN NOT NULL DEFAULT FALSE,
    drift_count     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS provider_snapshots (
    id              TEXT PRIMARY KEY NOT NULL,
    repository_id   TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    change_id       TEXT REFERENCES changes(id) ON DELETE SET NULL,
    fetched_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    body            JSONB NOT NULL,
    digest          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS principal_grants (
    id              TEXT PRIMARY KEY NOT NULL,
    principal       TEXT NOT NULL,
    principal_kind  TEXT NOT NULL,
    role            TEXT NOT NULL,
    team            TEXT,
    granted_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    granted_by      TEXT NOT NULL,
    expires_at      TIMESTAMPTZ
);
