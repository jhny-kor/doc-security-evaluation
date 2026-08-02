-- Grant only the runtime operations needed by PostgresStore.
-- The migration/bootstrap role owns the tables; ksecproof_app is the runtime account.
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'ksecproof_app') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA public TO ksecproof_app';
    EXECUTE 'GRANT SELECT, INSERT ON idempotency_records TO ksecproof_app';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE ON jobs TO ksecproof_app';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE ON runtime_objects, runtime_project_acl, runtime_idempotency TO ksecproof_app';
    EXECUTE 'GRANT SELECT, INSERT ON runtime_audit_events, runtime_audit_checkpoints TO ksecproof_app';
    EXECUTE 'GRANT USAGE, SELECT ON SEQUENCE runtime_audit_events_sequence_seq, runtime_audit_checkpoints_checkpoint_id_seq TO ksecproof_app';
    EXECUTE 'REVOKE UPDATE, DELETE ON runtime_audit_events, runtime_audit_checkpoints, audit_events FROM ksecproof_app';
  END IF;
END
$$;

-- This is intentionally a no-op when an institution has not yet provisioned
-- ksecproof_app. The production bootstrap must create that role before running
-- migrations, then verify these grants with has_table_privilege().
