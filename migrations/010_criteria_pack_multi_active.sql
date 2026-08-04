-- Common quality, NIS, and ISMS-P tracks are independently executable.
-- Older deployments created a global one-active index in migration 005;
-- remove it before persisting the per-pack active flags.
DROP INDEX IF EXISTS runtime_criteria_packs_one_active;
