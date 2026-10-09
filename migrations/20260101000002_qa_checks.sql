-- 20260101000002_qa_checks.sql
-- Persistence for the QA checks: visual regression (Argos-style baseline
-- review), accessibility (WCAG) audits and passive web-security scans.
--
-- Shapes are declared in `caretaker-domain` (`qa.rs`); the SQL that reads and
-- writes these tables lives only in `caretaker-evidence` (`qa_store.rs`).
-- Every statement is idempotent so the migration can be re-applied and every
-- write can be replayed (stable ids are derived from the content).
--
-- Baseline acceptance is human-only: the CHECK constraints and the trigger
-- below make it impossible, at the database level, to record an accepted or
-- rejected baseline whose `decided_by` is not a `human_*` principal, or to
-- change a decision once it has been taken.

CREATE TABLE IF NOT EXISTS qa_runs (
    id                  TEXT PRIMARY KEY NOT NULL,
    repository_id       TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    change_id           TEXT REFERENCES changes(id) ON DELETE SET NULL,
    kind                TEXT NOT NULL
        CHECK (kind IN ('visual_regression', 'accessibility_audit', 'web_security_scan')),
    branch              TEXT NOT NULL,
    head_sha            TEXT NOT NULL,
    base_sha            TEXT,
    producer            TEXT NOT NULL,
    producer_version    TEXT NOT NULL,
    schema_version      TEXT NOT NULL,
    report_digest       TEXT NOT NULL,
    report_url          TEXT,
    policy_digest       TEXT NOT NULL,
    verdict             TEXT NOT NULL
        CHECK (verdict IN ('passed', 'failed', 'awaiting_review', 'errored')),
    summary             JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at          TIMESTAMPTZ NOT NULL,
    completed_at        TIMESTAMPTZ NOT NULL,
    recorded_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_qa_runs_change
    ON qa_runs (change_id, completed_at DESC);
CREATE INDEX IF NOT EXISTS idx_qa_runs_head
    ON qa_runs (repository_id, head_sha, kind, completed_at DESC);
CREATE INDEX IF NOT EXISTS idx_qa_runs_retention
    ON qa_runs (repository_id, branch, kind, completed_at DESC);

-- One row per visual target of a run. `target_key` is the canonical
-- name + viewport + theme + locale key (see `TargetKey::canonical`).
CREATE TABLE IF NOT EXISTS qa_visual_results (
    run_id              TEXT NOT NULL REFERENCES qa_runs(id) ON DELETE CASCADE,
    target_key          TEXT NOT NULL,
    snapshot_id         TEXT NOT NULL,
    status              TEXT NOT NULL
        CHECK (status IN ('passed', 'changed', 'new', 'accepted', 'error')),
    name                TEXT NOT NULL,
    viewport_name       TEXT NOT NULL DEFAULT '',
    viewport_width      INTEGER NOT NULL CHECK (viewport_width > 0),
    viewport_height     INTEGER NOT NULL CHECK (viewport_height > 0),
    theme               TEXT NOT NULL,
    locale              TEXT NOT NULL,
    baseline_blake3     TEXT CHECK (baseline_blake3 IS NULL OR baseline_blake3 ~ '^[0-9a-f]{64}$'),
    current_blake3      TEXT CHECK (current_blake3 IS NULL OR current_blake3 ~ '^[0-9a-f]{64}$'),
    baseline_branch     TEXT,
    region_count        INTEGER,
    changed_pixels      BIGINT,
    changed_percentage  DOUBLE PRECISION,
    body                JSONB NOT NULL,
    PRIMARY KEY (run_id, target_key)
);

CREATE INDEX IF NOT EXISTS idx_qa_visual_results_current
    ON qa_visual_results (current_blake3);

-- Baselines and baseline candidates. Content-addressed (BLAKE3 of the PNG),
-- per repository and branch, per target.
CREATE TABLE IF NOT EXISTS qa_baselines (
    id                  TEXT PRIMARY KEY NOT NULL,
    repository_id       TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    branch              TEXT NOT NULL,
    target_key          TEXT NOT NULL,
    name                TEXT NOT NULL,
    viewport_name       TEXT NOT NULL DEFAULT '',
    viewport_width      INTEGER NOT NULL CHECK (viewport_width > 0),
    viewport_height     INTEGER NOT NULL CHECK (viewport_height > 0),
    theme               TEXT NOT NULL,
    locale              TEXT NOT NULL,
    content_blake3      TEXT NOT NULL CHECK (content_blake3 ~ '^[0-9a-f]{64}$'),
    width               INTEGER NOT NULL CHECK (width > 0),
    height              INTEGER NOT NULL CHECK (height > 0),
    snapshot_id         TEXT NOT NULL,
    status              TEXT NOT NULL
        CHECK (status IN ('pending', 'proposed', 'accepted', 'rejected')),
    proposed_by         TEXT,
    proposed_at         TIMESTAMPTZ,
    decided_by          TEXT,
    decided_at          TIMESTAMPTZ,
    reason              TEXT,
    replaces_blake3     TEXT CHECK (replaces_blake3 IS NULL OR replaces_blake3 ~ '^[0-9a-f]{64}$'),
    source_run          TEXT REFERENCES qa_runs(id) ON DELETE SET NULL,
    change_id           TEXT REFERENCES changes(id) ON DELETE SET NULL,
    promoted_from       TEXT,
    promoted_sha        TEXT,
    created_at          TIMESTAMPTZ NOT NULL,
    UNIQUE (repository_id, branch, target_key, content_blake3),
    -- accepted/rejected requires a human decider and a decision time;
    -- pending/proposed must have neither.
    CONSTRAINT qa_baselines_human_decision_chk CHECK (
        (status IN ('accepted', 'rejected')
            AND decided_by IS NOT NULL
            AND LEFT(decided_by, 6) = 'human_'
            AND decided_at IS NOT NULL)
        OR
        (status IN ('pending', 'proposed')
            AND decided_by IS NULL
            AND decided_at IS NULL)
    ),
    CONSTRAINT qa_baselines_proposal_chk CHECK (
        status <> 'proposed' OR (proposed_by IS NOT NULL AND proposed_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_qa_baselines_lookup
    ON qa_baselines (repository_id, branch, target_key, status, decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_qa_baselines_change
    ON qa_baselines (change_id, status);

-- Decisions are final: once a baseline is accepted or rejected, neither the
-- status nor the decision metadata may change (a new candidate is a new row).
CREATE OR REPLACE FUNCTION qa_baselines_decision_is_final() RETURNS trigger AS $$
BEGIN
    IF OLD.status IN ('accepted', 'rejected') AND (
        NEW.status IS DISTINCT FROM OLD.status
        OR NEW.decided_by IS DISTINCT FROM OLD.decided_by
        OR NEW.decided_at IS DISTINCT FROM OLD.decided_at
        OR NEW.content_blake3 IS DISTINCT FROM OLD.content_blake3
    ) THEN
        RAISE EXCEPTION 'qa_baselines: decision on % is final', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS qa_baselines_decision_is_final_trg ON qa_baselines;
CREATE TRIGGER qa_baselines_decision_is_final_trg
    BEFORE UPDATE ON qa_baselines
    FOR EACH ROW EXECUTE FUNCTION qa_baselines_decision_is_final();

-- Accessibility and web-security findings of a run.
CREATE TABLE IF NOT EXISTS qa_findings (
    id                  TEXT PRIMARY KEY NOT NULL,
    run_id              TEXT NOT NULL REFERENCES qa_runs(id) ON DELETE CASCADE,
    kind                TEXT NOT NULL
        CHECK (kind IN ('accessibility_audit', 'web_security_scan')),
    rule                TEXT NOT NULL,
    severity            TEXT,
    sc                  TEXT,
    level               TEXT CHECK (level IS NULL OR level IN ('A', 'AA', 'AAA')),
    location            TEXT,
    message             TEXT,
    fingerprint         TEXT NOT NULL,
    suppressed          BOOLEAN NOT NULL DEFAULT FALSE,
    suppression_reason  TEXT,
    suppression_expires DATE,
    body                JSONB NOT NULL,
    CONSTRAINT qa_findings_suppression_chk CHECK (
        NOT suppressed OR (suppression_reason IS NOT NULL AND suppression_expires IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_qa_findings_run
    ON qa_findings (run_id, kind);
CREATE INDEX IF NOT EXISTS idx_qa_findings_rule
    ON qa_findings (rule, severity);

-- What caretaker last published to the forge, per (repository, head, check
-- kind). The scheduled reconciliation compares this with the latest run and
-- republishes anything missing, stale or failed. Only the forge-status-writer
-- principal publishes (enforced in code by the authorizer, not here).
CREATE TABLE IF NOT EXISTS qa_publications (
    repository_id       TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    head_sha            TEXT NOT NULL,
    kind                TEXT NOT NULL
        CHECK (kind IN ('visual_regression', 'accessibility_audit', 'web_security_scan')),
    run_id              TEXT NOT NULL,
    verdict             TEXT NOT NULL
        CHECK (verdict IN ('passed', 'failed', 'awaiting_review', 'errored')),
    description         TEXT NOT NULL,
    target_url          TEXT,
    published_at        TIMESTAMPTZ NOT NULL,
    failed_attempts     INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    last_error          TEXT,
    PRIMARY KEY (repository_id, head_sha, kind)
);
