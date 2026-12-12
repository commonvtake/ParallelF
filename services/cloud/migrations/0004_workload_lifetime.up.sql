-- Workloads can end on their own: pf-cloudd deletes them at expires_at.
-- Lab workloads always get one (the Security Lab's backstop when pf-labd
-- is not running).
ALTER TABLE cloud.workloads ADD COLUMN expires_at timestamptz;
CREATE INDEX workloads_expiry ON cloud.workloads (expires_at) WHERE expires_at IS NOT NULL AND deleted_at IS NULL;
