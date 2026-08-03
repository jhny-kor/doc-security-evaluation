-- Extend governance states without changing immutable manifest payloads.
ALTER TABLE runtime_criteria_packs
  DROP CONSTRAINT IF EXISTS runtime_criteria_packs_lifecycle_state_check;

ALTER TABLE runtime_criteria_packs
  ADD CONSTRAINT runtime_criteria_packs_lifecycle_state_check
  CHECK (lifecycle_state IN (
    'REGISTERED', 'IN_REVIEW', 'APPROVED', 'ACTIVE', 'RETIRED', 'REVOKED', 'ARCHIVED'
  ));

REVOKE UPDATE, DELETE ON runtime_criteria_packs FROM PUBLIC;
