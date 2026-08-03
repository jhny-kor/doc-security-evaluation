-- Project the validated runtime snapshot into the normalized reporting tables.
-- Runtime JSON remains the restore source; these rows make PostgreSQL queries,
-- retention reports, and audit review usable without decoding application state.
ALTER TABLE assessment_runs
  ADD COLUMN IF NOT EXISTS error_code text;

ALTER TABLE evidence_versions
  ADD COLUMN IF NOT EXISTS ingest_status text NOT NULL DEFAULT 'SEALED';

DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'ksecproof_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE ON organizations, users, projects, project_members, evidence, evidence_versions, parse_artifacts, extracted_facts, assessment_runs, evidence_links, control_assessments, findings, review_decisions, remediation_requests TO ksecproof_app';
    EXECUTE 'GRANT SELECT, INSERT ON reports TO ksecproof_app';
    EXECUTE 'GRANT SELECT, INSERT ON audit_events TO ksecproof_app';
    EXECUTE 'REVOKE UPDATE, DELETE ON audit_events FROM ksecproof_app';
  END IF;
END
$$;
