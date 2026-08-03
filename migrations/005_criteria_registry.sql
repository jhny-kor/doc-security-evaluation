-- Immutable criteria manifests and their active pointer.
-- The application only inserts/replaces the same immutable payload; a changed
-- pack_id@version is rejected before this table is reached.
CREATE TABLE IF NOT EXISTS runtime_criteria_packs (
  pack_key text PRIMARY KEY,
  payload jsonb NOT NULL,
  active boolean NOT NULL DEFAULT false,
  retired boolean NOT NULL DEFAULT false,
  lifecycle_state text NOT NULL DEFAULT 'REGISTERED',
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (length(pack_key) > 0),
  CHECK (lifecycle_state IN ('REGISTERED', 'IN_REVIEW', 'APPROVED', 'ACTIVE', 'RETIRED'))
);

ALTER TABLE runtime_criteria_packs
  ADD COLUMN IF NOT EXISTS retired boolean NOT NULL DEFAULT false;
ALTER TABLE runtime_criteria_packs
  ADD COLUMN IF NOT EXISTS lifecycle_state text NOT NULL DEFAULT 'REGISTERED';

CREATE UNIQUE INDEX IF NOT EXISTS runtime_criteria_packs_one_active
  ON runtime_criteria_packs (active)
  WHERE active;

CREATE OR REPLACE FUNCTION ksecproof_criteria_pack_immutable()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.pack_key <> OLD.pack_key OR NEW.payload IS DISTINCT FROM OLD.payload THEN
    RAISE EXCEPTION 'criteria pack manifest is immutable for %', OLD.pack_key;
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS runtime_criteria_packs_immutable ON runtime_criteria_packs;
CREATE TRIGGER runtime_criteria_packs_immutable
  BEFORE UPDATE ON runtime_criteria_packs
  FOR EACH ROW EXECUTE FUNCTION ksecproof_criteria_pack_immutable();

REVOKE UPDATE, DELETE ON runtime_criteria_packs FROM PUBLIC;

DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'ksecproof_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE ON runtime_criteria_packs TO ksecproof_app';
    EXECUTE 'REVOKE DELETE ON runtime_criteria_packs FROM ksecproof_app';
  END IF;
END
$$;
