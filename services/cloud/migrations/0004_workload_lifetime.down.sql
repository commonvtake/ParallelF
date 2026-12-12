DROP INDEX IF EXISTS cloud.workloads_expiry;
ALTER TABLE cloud.workloads DROP COLUMN IF EXISTS expires_at;
