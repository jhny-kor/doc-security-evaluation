-- Rules MVP workflow fields kept in the normalized PostgreSQL contract. The
-- runtime snapshot tables remain the application restore path for the alpha.
ALTER TABLE projects
  ADD COLUMN IF NOT EXISTS reviewer_user_ids jsonb NOT NULL DEFAULT '[]',
  ADD COLUMN IF NOT EXISTS assets jsonb NOT NULL DEFAULT '[]',
  ADD COLUMN IF NOT EXISTS retention_policy_id text;

ALTER TABLE evidence_links
  ADD COLUMN IF NOT EXISTS score numeric,
  ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT 'SYSTEM',
  ADD COLUMN IF NOT EXISTS locked boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS excluded boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS created_by text NOT NULL DEFAULT 'system',
  ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE review_decisions
  ADD COLUMN IF NOT EXISTS reason_code text NOT NULL DEFAULT 'OTHER';

CREATE TABLE IF NOT EXISTS remediation_requests (
  remediation_id uuid PRIMARY KEY,
  project_id uuid NOT NULL REFERENCES projects(project_id),
  finding_id uuid NOT NULL REFERENCES findings(finding_id),
  assignee_id text NOT NULL,
  due_date date,
  request_text text NOT NULL,
  required_evidence_type text,
  response_text text,
  response_evidence_version_ids jsonb NOT NULL DEFAULT '[]',
  state text NOT NULL DEFAULT 'OPEN',
  resolution_reason text,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (state IN ('OPEN', 'RESPONDED', 'RESOLVED', 'PARTIALLY_RESOLVED',
                   'UNRESOLVED', 'CANCELLED'))
);

REVOKE UPDATE, DELETE ON remediation_requests FROM PUBLIC;
