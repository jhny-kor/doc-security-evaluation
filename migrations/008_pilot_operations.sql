-- Pilot operations: durable account registry, retention, destruction requests,
-- and cancellable run metadata. Runtime JSON remains the validated snapshot.
CREATE TABLE IF NOT EXISTS runtime_users (
  user_id text PRIMARY KEY,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (length(user_id) > 0)
);

CREATE TABLE IF NOT EXISTS runtime_retention_policies (
  policy_id text PRIMARY KEY,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (length(policy_id) > 0)
);

ALTER TABLE assessment_runs
  ADD COLUMN IF NOT EXISTS cancel_requested_at timestamptz,
  ADD COLUMN IF NOT EXISTS cancelled_by text,
  ADD COLUMN IF NOT EXISTS retry_of_run_id uuid REFERENCES assessment_runs(run_id);

REVOKE UPDATE, DELETE ON runtime_users, runtime_retention_policies FROM PUBLIC;

DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'ksecproof_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE ON runtime_users, runtime_retention_policies TO ksecproof_app';
    EXECUTE 'REVOKE DELETE ON runtime_users, runtime_retention_policies FROM ksecproof_app';
  END IF;
END
$$;
