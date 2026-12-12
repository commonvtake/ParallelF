DROP TABLE IF EXISTS lab.outbox, lab.audit_log, lab.findings, lab.experiments, lab.environments;
DROP FUNCTION IF EXISTS lab.audit_log_is_append_only();
