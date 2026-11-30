-- Smoke test for migrations/20260101000002_qa_checks.sql and the statements in
-- caretaker-evidence `qa_store::sql`. Run by scripts/check-qa-migration.sh,
-- which prepends one `PREPARE <name> AS <statement>;` per statement.
-- Any failed ASSERT or unexpected error aborts with a non-zero exit.

-- Parents required by the foreign keys (init migration).
INSERT INTO tenants (id, display_name) VALUES ('tenant_t', 'T');
INSERT INTO forges (id, tenant_id, provider_kind, instance, base_url, credential_ref)
VALUES ('forge_1', 'tenant_t', 'github', 'gh', 'https://api.github.com', 'ref');
INSERT INTO repositories (id, tenant_id, forge_id, namespace, name, default_branch, canonical_uri,
                          classification, ownership, policy_bundle, lifecycle_state, enroll_mode)
VALUES ('repo_1', 'tenant_t', 'forge_1', 'acme', 'web', 'main', 'https://github.com/acme/web',
        '{}', '{}', '{}', 'active', 'observe');
INSERT INTO changes (id, tenant_id, repository_id, provider_kind, native_change_id, kind, origin,
                     source_branch, source_head_sha, target_branch, base_sha, lifecycle_state,
                     merge_state, review_state, policy_state)
VALUES ('chg_1', 'tenant_t', 'repo_1', 'github', '7', 'dependency_update', 'bot', 'feat/x',
        'abcdef0', 'main', '1234567', 'open', '{}', 'pending', '{}');

-- ---- runs: idempotent upsert, verdict updates, started_at preserved -------------------------
EXECUTE upsert_run('qarun_1', 'repo_1', 'chg_1', 'visual_regression', 'feat/x', 'abcdef0', '1234567',
  'webfold-qa', '1', '1.0', 'sha256:aa', NULL, 'sha256:bb', 'failed', '{"awaiting_review":1}',
  '2026-10-09T10:00:00Z', '2026-10-09T10:00:00Z');
EXECUTE upsert_run('qarun_1', 'repo_1', NULL, 'visual_regression', 'feat/x', 'abcdef0', '1234567',
  'webfold-qa', '1', '1.0', 'sha256:aa', 'https://ci/r', 'sha256:bb', 'passed', '{}',
  '2026-10-09T11:00:00Z', '2026-10-09T11:00:00Z');
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_runs) = 1, 'upsert_run must be idempotent';
  ASSERT (SELECT verdict FROM qa_runs WHERE id = 'qarun_1') = 'passed', 'verdict updated';
  ASSERT (SELECT started_at FROM qa_runs WHERE id = 'qarun_1') = '2026-10-09T10:00:00Z', 'started_at kept';
  ASSERT (SELECT change_id FROM qa_runs WHERE id = 'qarun_1') = 'chg_1', 'change_id kept when replay has NULL';
  ASSERT (SELECT report_url FROM qa_runs WHERE id = 'qarun_1') = 'https://ci/r', 'report_url filled in';
END $$;

-- bad verdict / kind are rejected by CHECK
DO $$ BEGIN
  BEGIN
    EXECUTE $q$EXECUTE upsert_run('qarun_x', 'repo_1', NULL, 'visual_regression', 'b', 'abcdef0', NULL, 'p', '1', '1.0',
      'sha256:aa', NULL, 'sha256:bb', 'maybe', '{}', now(), now())$q$;
    RAISE EXCEPTION 'bad verdict was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END $$;

-- ---- visual results ----------------------------------------------------------------------------
EXECUTE upsert_visual('qarun_1', E'home\x1f1280x720\x1flight\x1fen-US', 'snap_1', 'changed', 'home', 'desktop',
  1280, 720, 'light', 'en-US', repeat('a', 64), repeat('b', 64), 'main', 2, 1500, 0.16, '{}');
EXECUTE upsert_visual('qarun_1', E'home\x1f1280x720\x1flight\x1fen-US', 'snap_1', 'passed', 'home', 'desktop',
  1280, 720, 'light', 'en-US', repeat('b', 64), repeat('b', 64), 'main', NULL, NULL, NULL, '{}');
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_visual_results) = 1, 'upsert_visual idempotent';
  ASSERT (SELECT status FROM qa_visual_results) = 'passed', 'visual status updated';
END $$;
DO $$ BEGIN
  BEGIN
    EXECUTE $q$EXECUTE upsert_visual('qarun_1', 'k2', 'snap_2', 'changed', 'n', '', 1, 1, 't', 'l', 'NOT-A-HASH', NULL, NULL, NULL, NULL, NULL, '{}')$q$;
    RAISE EXCEPTION 'bad hash was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END $$;

-- ---- baselines: candidate, proposal, human decision ------------------------------------------
-- id repo branch target name vp_name vw vh theme locale content w h snap status
-- proposed_by proposed_at decided_by decided_at reason replaces source_run change promoted_from promoted_sha created
EXECUTE insert_baseline('bsl_1', 'repo_1', 'feat/x', E'home\x1f1280x720\x1flight\x1fen-US', 'home', 'desktop',
  1280, 720, 'light', 'en-US', repeat('b', 64), 1280, 720, 'snap_1', 'pending',
  NULL, NULL, NULL, NULL, NULL, repeat('a', 64), 'qarun_1', 'chg_1', NULL, NULL, '2026-10-09T10:00:00Z');
-- replay of the same candidate is a no-op
EXECUTE insert_baseline('bsl_1', 'repo_1', 'feat/x', E'home\x1f1280x720\x1flight\x1fen-US', 'home', 'desktop',
  1280, 720, 'light', 'en-US', repeat('b', 64), 1280, 720, 'snap_1', 'pending',
  NULL, NULL, NULL, NULL, NULL, repeat('a', 64), 'qarun_1', 'chg_1', NULL, NULL, '2026-10-09T10:05:00Z');
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_baselines) = 1, 'insert_baseline idempotent';
  ASSERT (SELECT created_at FROM qa_baselines) = '2026-10-09T10:00:00Z', 'replay did not rewrite the row';
END $$;

-- a service principal cannot be recorded as a decider (CHECK)
DO $$ BEGIN
  BEGIN
    EXECUTE $q$EXECUTE decide_baseline('bsl_1', 'accepted', 'service://agent-proposer', now(), 'x')$q$;
    RAISE EXCEPTION 'agent decision was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    EXECUTE $q$EXECUTE decide_baseline('bsl_1', 'accepted', 'agent-proposer', now(), 'x')$q$;
    RAISE EXCEPTION 'agent decision was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  ASSERT (SELECT status FROM qa_baselines WHERE id = 'bsl_1') = 'pending', 'still pending';
END $$;

-- a proposal needs a proposer and keeps the baseline undecided
EXECUTE propose_baseline('bsl_1', 'agent-proposer', '2026-10-09T10:10:00Z', 'looks intended');
DO $$ BEGIN
  ASSERT (SELECT status FROM qa_baselines WHERE id = 'bsl_1') = 'proposed', 'proposed';
  ASSERT (SELECT decided_by FROM qa_baselines WHERE id = 'bsl_1') IS NULL, 'proposal is not a decision';
END $$;

-- the human decision
EXECUTE decide_baseline('bsl_1', 'accepted', 'human_alice', '2026-10-09T10:20:00Z', 'intended redesign');
DO $$ BEGIN
  ASSERT (SELECT status FROM qa_baselines WHERE id = 'bsl_1') = 'accepted', 'accepted';
  ASSERT (SELECT decided_by FROM qa_baselines WHERE id = 'bsl_1') = 'human_alice', 'decider recorded';
  ASSERT (SELECT reason FROM qa_baselines WHERE id = 'bsl_1') = 'intended redesign', 'reason recorded';
  ASSERT (SELECT proposed_by FROM qa_baselines WHERE id = 'bsl_1') = 'agent-proposer', 'proposer kept for audit';
END $$;

-- decisions are final: the guarded UPDATE touches 0 rows, and a raw UPDATE hits the trigger
EXECUTE decide_baseline('bsl_1', 'rejected', 'human_bob', '2026-10-09T10:30:00Z', 'changed my mind');
EXECUTE propose_baseline('bsl_1', 'agent-proposer', '2026-10-09T10:31:00Z', NULL);
DO $$ BEGIN
  ASSERT (SELECT status FROM qa_baselines WHERE id = 'bsl_1') = 'accepted', 'decision is final';
  ASSERT (SELECT decided_by FROM qa_baselines WHERE id = 'bsl_1') = 'human_alice', 'decider unchanged';
  BEGIN
    UPDATE qa_baselines SET status = 'rejected', decided_by = 'human_bob' WHERE id = 'bsl_1';
    RAISE EXCEPTION 'raw update of a decided baseline was allowed';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END $$;

-- a replayed candidate cannot reset the decision
EXECUTE insert_baseline('bsl_1', 'repo_1', 'feat/x', E'home\x1f1280x720\x1flight\x1fen-US', 'home', 'desktop',
  1280, 720, 'light', 'en-US', repeat('b', 64), 1280, 720, 'snap_1', 'pending',
  NULL, NULL, NULL, NULL, NULL, repeat('a', 64), 'qarun_1', 'chg_1', NULL, NULL, '2026-10-09T12:00:00Z');
DO $$ BEGIN
  ASSERT (SELECT status FROM qa_baselines WHERE id = 'bsl_1') = 'accepted', 'replay did not reset the decision';
END $$;

-- 'proposed' without a proposer is rejected
DO $$ BEGIN
  BEGIN
    EXECUTE $q$EXECUTE insert_baseline('bsl_p', 'repo_1', 'feat/x', 'k3', 'n', '', 1, 1, 't', 'l', repeat('c', 64), 1, 1,
      'snap_3', 'proposed', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, now())$q$;
    RAISE EXCEPTION 'proposed without proposer was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END $$;

-- ---- promotion onto the default branch -------------------------------------------------------
EXECUTE promote_baseline('bsl_main', 'repo_1', 'main', E'home\x1f1280x720\x1flight\x1fen-US', 'home', 'desktop',
  1280, 720, 'light', 'en-US', repeat('b', 64), 1280, 720, 'snap_1', 'accepted',
  'agent-proposer', '2026-10-09T10:10:00Z', 'human_alice', '2026-10-09T10:20:00Z', 'intended redesign', repeat('a', 64),
  'qarun_1', 'chg_1', 'bsl_1', 'deadbeef1', '2026-10-09T13:00:00Z');
EXECUTE promote_baseline('bsl_main', 'repo_1', 'main', E'home\x1f1280x720\x1flight\x1fen-US', 'home', 'desktop',
  1280, 720, 'light', 'en-US', repeat('b', 64), 1280, 720, 'snap_1', 'accepted',
  'agent-proposer', '2026-10-09T10:10:00Z', 'human_alice', '2026-10-09T10:20:00Z', 'intended redesign', repeat('a', 64),
  'qarun_1', 'chg_1', 'bsl_1', 'deadbeef1', '2026-10-09T14:00:00Z');
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_baselines WHERE branch = 'main') = 1, 'promotion is idempotent';
  ASSERT (SELECT promoted_from FROM qa_baselines WHERE id = 'bsl_main') = 'bsl_1', 'promotion provenance';
  ASSERT (SELECT promoted_sha FROM qa_baselines WHERE id = 'bsl_main') = 'deadbeef1', 'merge commit recorded';
  ASSERT (SELECT created_at FROM qa_baselines WHERE id = 'bsl_main') = '2026-10-09T13:00:00Z', 'replay did not rewrite';
END $$;

-- ---- findings --------------------------------------------------------------------------------
EXECUTE upsert_finding('qafind_1', 'qarun_1', 'accessibility_audit', 'WCAG-1.1.1', 'critical', '1.1.1', 'A',
  'img', 'Image missing alt', 'fp1', false, NULL, NULL, '{}');
EXECUTE upsert_finding('qafind_1', 'qarun_1', 'accessibility_audit', 'WCAG-1.1.1', 'critical', '1.1.1', 'A',
  'img', 'Image missing alt', 'fp1', true, 'tracked in A11Y-1', '2026-12-31', '{}');
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_findings) = 1, 'upsert_finding idempotent';
  ASSERT (SELECT suppressed FROM qa_findings WHERE id = 'qafind_1'), 'suppression recorded';
  BEGIN
    EXECUTE $q$EXECUTE upsert_finding('qafind_2', 'qarun_1', 'web_security_scan', 'R', 'high', NULL, NULL, 'u', 'm', 'fp2',
      true, NULL, NULL, '{}')$q$;
    RAISE EXCEPTION 'suppression without reason/expiry was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END $$;

-- ---- reads: every SELECT statement executes; the current baseline is the accepted one -------
\o /dev/null
EXECUTE select_baseline('bsl_1');
EXECUTE select_current_baseline('repo_1', 'feat/x', E'home\x1f1280x720\x1flight\x1fen-US');
EXECUTE list_baselines('repo_1', NULL, NULL, 'chg_1');
EXECUTE select_run('qarun_1');
EXECUTE select_latest_run('repo_1', 'abcdef0', 'visual_regression');
EXECUTE select_runs_for_change('chg_1');
EXECUTE select_visual_for_run('qarun_1');
EXECUTE select_findings_for_run('qarun_1');
\o
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_baselines WHERE repository_id = 'repo_1') = 2;
  ASSERT (SELECT id FROM qa_baselines
          WHERE repository_id = 'repo_1' AND branch = 'feat/x' AND status = 'accepted'
          ORDER BY decided_at DESC, id DESC LIMIT 1) = 'bsl_1', 'current baseline is the accepted one';
END $$;

-- ---- retention: keep the newest run per repo/branch/kind, cascade children, keep baselines ----
EXECUTE upsert_run('qarun_old1', 'repo_1', NULL, 'visual_regression', 'feat/y', 'abcdef0', NULL, 'p', '1', '1.0',
  'sha256:aa', NULL, 'sha256:bb', 'passed', '{}', '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z');
EXECUTE upsert_run('qarun_old2', 'repo_1', NULL, 'visual_regression', 'feat/y', 'abcdef1', NULL, 'p', '1', '1.0',
  'sha256:aa', NULL, 'sha256:bb', 'passed', '{}', '2025-02-01T00:00:00Z', '2025-02-01T00:00:00Z');
EXECUTE upsert_run('qarun_old3', 'repo_1', NULL, 'accessibility_audit', 'feat/y', 'abcdef1', NULL, 'p', '1', '1.0',
  'sha256:aa', NULL, 'sha256:bb', 'passed', '{}', '2025-01-15T00:00:00Z', '2025-01-15T00:00:00Z');
EXECUTE upsert_finding('qafind_old', 'qarun_old1', 'accessibility_audit', 'r', 'minor', NULL, NULL, NULL, 'm', 'fp',
  false, NULL, NULL, '{}');
EXECUTE insert_baseline('bsl_old', 'repo_1', 'feat/y', 'k9', 'n', '', 1, 1, 't', 'l', repeat('d', 64), 1, 1, 'snap_9',
  'pending', NULL, NULL, NULL, NULL, NULL, NULL, 'qarun_old1', NULL, NULL, NULL, '2025-01-01T00:00:00Z');
EXECUTE purge_runs('2026-01-01T00:00:00Z');
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_runs WHERE id = 'qarun_old1') = 0, 'older run on the same branch/kind purged';
  ASSERT (SELECT count(*) FROM qa_runs WHERE id = 'qarun_old2') = 1, 'newest visual run on the branch kept';
  ASSERT (SELECT count(*) FROM qa_runs WHERE id = 'qarun_old3') = 1, 'only a11y run on the branch kept';
  ASSERT (SELECT count(*) FROM qa_runs WHERE id = 'qarun_1') = 1, 'recent run kept';
  ASSERT (SELECT count(*) FROM qa_findings WHERE id = 'qafind_old') = 0, 'findings cascade';
  ASSERT (SELECT source_run FROM qa_baselines WHERE id = 'bsl_old') IS NULL, 'baseline survives, run link cleared';
END $$;
EXECUTE purge_runs('2026-01-01T00:00:00Z');
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_runs) = 3, 'purge is idempotent';
END $$;

-- ---- publications: one row per (repo, head, kind), upserted ----------------------------------
EXECUTE upsert_publication('repo_1', 'abcdef0', 'visual_regression', 'qarun_1', 'failed', 'd', NULL, '2026-10-09T10:00:00Z', 0, NULL);
EXECUTE upsert_publication('repo_1', 'abcdef0', 'visual_regression', 'qarun_1', 'passed', 'd2', 'https://ci/r', '2026-10-09T11:00:00Z', 2, 'HTTP 502');
\o /dev/null
EXECUTE select_publication('repo_1', 'abcdef0', 'visual_regression');
\o
DO $$ BEGIN
  ASSERT (SELECT count(*) FROM qa_publications) = 1, 'publication upsert is idempotent';
  ASSERT (SELECT verdict FROM qa_publications) = 'passed', 'publication updated';
  ASSERT (SELECT failed_attempts FROM qa_publications) = 2, 'attempts recorded';
  BEGIN
    EXECUTE $q$EXECUTE upsert_publication('repo_1', 'abcdef0', 'visual_regression', 'r', 'passed', 'd', NULL, now(), -1, NULL)$q$;
    RAISE EXCEPTION 'negative attempts accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END $$;
