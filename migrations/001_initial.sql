-- PostgreSQL 16 production metadata contract. The Technical Alpha test store
-- is in-memory; this migration is kept explicit so deployment cannot infer a
-- mutable schema from Python objects.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS organizations (
  organization_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS users (
  user_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  external_id text NOT NULL UNIQUE,
  role text NOT NULL,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS projects (
  project_id uuid PRIMARY KEY,
  organization_id uuid REFERENCES organizations(organization_id),
  name text NOT NULL,
  assessment_type text NOT NULL,
  scope_statement text NOT NULL DEFAULT '',
  assessment_period_start date NOT NULL,
  assessment_period_end date NOT NULL,
  criteria_pack_versions jsonb NOT NULL,
  owner_user_id uuid REFERENCES users(user_id),
  data_classification text NOT NULL,
  status text NOT NULL,
  created_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS project_members (
  project_id uuid NOT NULL REFERENCES projects(project_id),
  user_id uuid NOT NULL REFERENCES users(user_id),
  role text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (project_id, user_id)
);
CREATE TABLE IF NOT EXISTS evidence (
  evidence_id uuid PRIMARY KEY,
  project_id uuid NOT NULL REFERENCES projects(project_id),
  evidence_type text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS evidence_versions (
  evidence_version_id uuid PRIMARY KEY,
  evidence_id uuid NOT NULL REFERENCES evidence(evidence_id),
  object_id uuid NOT NULL,
  file_name text NOT NULL,
  sha256 char(64) NOT NULL,
  size_bytes bigint NOT NULL,
  scan_status text NOT NULL,
  parse_state text NOT NULL,
  supersedes_version_id uuid REFERENCES evidence_versions(evidence_version_id),
  created_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS parse_artifacts (
  parse_artifact_id uuid PRIMARY KEY,
  evidence_version_id uuid NOT NULL REFERENCES evidence_versions(evidence_version_id),
  adapter_id text NOT NULL,
  adapter_version text NOT NULL,
  state text NOT NULL,
  ir_object_id uuid,
  canonical_hash char(64),
  warnings jsonb NOT NULL DEFAULT '[]',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS extracted_facts (
  fact_id uuid PRIMARY KEY,
  evidence_version_id uuid NOT NULL REFERENCES evidence_versions(evidence_version_id),
  document_ir_hash char(64) NOT NULL,
  fact_type text NOT NULL,
  raw_value text NOT NULL,
  normalized_value jsonb NOT NULL,
  source_span_ids jsonb NOT NULL,
  confidence numeric NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS assessment_runs (
  run_id uuid PRIMARY KEY,
  project_id uuid NOT NULL REFERENCES projects(project_id),
  state text NOT NULL,
  idempotency_key text,
  manifest jsonb,
  created_at timestamptz NOT NULL,
  finished_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS assessment_runs_idempotency ON assessment_runs(project_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS evidence_links (
  link_id uuid PRIMARY KEY,
  control_id text NOT NULL,
  evidence_version_id uuid NOT NULL REFERENCES evidence_versions(evidence_version_id),
  locator jsonb NOT NULL,
  quote text NOT NULL,
  relation text NOT NULL
);
CREATE TABLE IF NOT EXISTS control_assessments (
  assessment_id uuid PRIMARY KEY,
  run_id uuid NOT NULL REFERENCES assessment_runs(run_id),
  control_id text NOT NULL,
  applicability text NOT NULL,
  verdict text NOT NULL,
  review_state text NOT NULL,
  evidence_link_ids jsonb NOT NULL,
  finding_ids jsonb NOT NULL,
  decision_confidence numeric NOT NULL,
  proposal_reason text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS findings (
  finding_id uuid PRIMARY KEY,
  rule_id text NOT NULL,
  finding_type text NOT NULL,
  severity text NOT NULL,
  message text NOT NULL,
  source_fact_ids jsonb NOT NULL,
  source_span_ids jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS review_decisions (
  decision_id uuid PRIMARY KEY,
  assessment_id uuid NOT NULL REFERENCES control_assessments(assessment_id),
  reviewer_id uuid REFERENCES users(user_id),
  action text NOT NULL,
  final_verdict text NOT NULL,
  reason text NOT NULL,
  created_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
  report_id uuid PRIMARY KEY,
  project_id uuid NOT NULL REFERENCES projects(project_id),
  run_id uuid NOT NULL REFERENCES assessment_runs(run_id),
  revision integer NOT NULL,
  snapshot_hash char(64) NOT NULL,
  signature text NOT NULL,
  public_key text NOT NULL,
  json_object_id uuid NOT NULL,
  html_object_id uuid NOT NULL,
  pdf_object_id uuid NOT NULL,
  created_at timestamptz NOT NULL,
  UNIQUE(project_id, revision)
);
CREATE TABLE IF NOT EXISTS audit_events (
  event_id uuid PRIMARY KEY,
  event_type text NOT NULL,
  actor_id uuid,
  project_id uuid REFERENCES projects(project_id),
  payload jsonb NOT NULL,
  previous_hash char(64) NOT NULL,
  event_hash char(64) NOT NULL UNIQUE,
  created_at timestamptz NOT NULL
);

-- PUBLIC has no UPDATE/DELETE rights on audit_events. Migration 003 grants the
-- separate runtime role only SELECT/INSERT after the bootstrap role owns tables.
REVOKE UPDATE, DELETE ON audit_events FROM PUBLIC;
