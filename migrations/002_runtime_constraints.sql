-- Runtime queue and idempotency contract.  All writes are performed inside
-- PostgresStore transactions; row locks make competing workers safe.

CREATE TABLE IF NOT EXISTS idempotency_records (
  namespace text NOT NULL,
  idempotency_key text NOT NULL,
  value jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (namespace, idempotency_key),
  CHECK (length(namespace) > 0),
  CHECK (length(idempotency_key) > 0)
);

CREATE TABLE IF NOT EXISTS jobs (
  job_id uuid PRIMARY KEY,
  kind text NOT NULL,
  payload jsonb NOT NULL,
  idempotency_key text UNIQUE,
  status text NOT NULL DEFAULT 'PENDING',
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  available_at timestamptz NOT NULL DEFAULT now(),
  locked_by text,
  locked_at timestamptz,
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  CHECK (length(kind) > 0),
  CHECK (status IN ('PENDING', 'RUNNING', 'RETRY_WAIT', 'SUCCEEDED',
                   'FAILED_RETRYABLE', 'FAILED_PERMANENT',
                   'CANCEL_REQUESTED', 'CANCELLED')),
  CHECK ((status = 'RUNNING') = (locked_by IS NOT NULL AND locked_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS jobs_claimable_idx
  ON jobs (available_at, created_at)
  WHERE status IN ('PENDING', 'RETRY_WAIT');

CREATE INDEX IF NOT EXISTS jobs_expired_leases_idx
  ON jobs (locked_at)
  WHERE status = 'RUNNING';

-- Runtime snapshots preserve the validated application state across restarts.
-- They supplement, rather than replace, the normalized tables in 001_initial.sql.
CREATE TABLE IF NOT EXISTS runtime_objects (
  kind text NOT NULL,
  object_id uuid NOT NULL,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (kind, object_id),
  CHECK (length(kind) > 0)
);

CREATE TABLE IF NOT EXISTS runtime_project_acl (
  project_id uuid NOT NULL,
  user_id text NOT NULL,
  role text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (project_id, user_id),
  CHECK (length(user_id) > 0),
  CHECK (role IN ('owner', 'operator', 'reviewer', 'auditor', 'admin'))
);

CREATE TABLE IF NOT EXISTS runtime_idempotency (
  idempotency_key text PRIMARY KEY,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (length(idempotency_key) > 0)
);

CREATE TABLE IF NOT EXISTS runtime_audit_events (
  event_id uuid PRIMARY KEY,
  sequence bigserial NOT NULL,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE runtime_audit_events
  ADD COLUMN IF NOT EXISTS sequence bigserial;

CREATE INDEX IF NOT EXISTS runtime_audit_events_created_idx
  ON runtime_audit_events (created_at, event_id);

CREATE UNIQUE INDEX IF NOT EXISTS runtime_audit_events_sequence_idx
  ON runtime_audit_events (sequence);

CREATE TABLE IF NOT EXISTS runtime_audit_checkpoints (
  checkpoint_id bigserial PRIMARY KEY,
  checkpoint_hash text NOT NULL,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (checkpoint_hash)
);

ALTER TABLE runtime_audit_checkpoints
  ADD COLUMN IF NOT EXISTS checkpoint_hash text;

CREATE UNIQUE INDEX IF NOT EXISTS runtime_audit_checkpoints_hash_idx
  ON runtime_audit_checkpoints (checkpoint_hash)
  WHERE checkpoint_hash IS NOT NULL;

-- The application role needs INSERT/SELECT plus sequence usage here, but never
-- UPDATE/DELETE.  A deployment role should grant those exact privileges.
REVOKE UPDATE, DELETE ON runtime_audit_events, runtime_audit_checkpoints FROM PUBLIC;
