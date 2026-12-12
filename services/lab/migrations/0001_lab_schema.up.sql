-- ParallelF Security Lab: environments on Cloud lab networks, experiments
-- and findings, the audit trail and the event outbox.

CREATE TABLE lab.environments (
    id             uuid        PRIMARY KEY,
    name           text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{1,22}[a-z0-9]$'),
    project_id     uuid        NOT NULL,
    profile        text        NOT NULL,
    state          text        NOT NULL CHECK (state IN ('REQUESTED', 'PROVISIONING', 'VERIFYING', 'READY',
                                                         'DESTROYING', 'DESTROYED', 'FAILED')),
    status_message text        NOT NULL DEFAULT '',
    failure        text        NOT NULL DEFAULT '',
    ttl_seconds    integer     NOT NULL CHECK (ttl_seconds BETWEEN 120 AND 86400),
    expires_at     timestamptz NOT NULL,
    network_id     uuid,
    network_name   text        NOT NULL DEFAULT '',
    cidr           cidr,
    workloads      jsonb       NOT NULL DEFAULT '[]',
    isolation      jsonb       NOT NULL DEFAULT '{"status":"pending","checks":[]}',
    created_by     text        NOT NULL,
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    state_since    timestamptz NOT NULL,
    ended_at       timestamptz
);
-- One live environment per name; one live environment per range.
CREATE UNIQUE INDEX environments_live_name ON lab.environments (name) WHERE ended_at IS NULL;
CREATE UNIQUE INDEX environments_live_cidr ON lab.environments (cidr) WHERE ended_at IS NULL AND cidr IS NOT NULL;
CREATE INDEX environments_active ON lab.environments (state_since) WHERE ended_at IS NULL;

CREATE TABLE lab.experiments (
    id             uuid        PRIMARY KEY,
    title          text        NOT NULL,
    environment_id uuid        REFERENCES lab.environments (id),
    target_id      text        NOT NULL DEFAULT '',
    target_sha256  text        NOT NULL DEFAULT '',
    technique      text        NOT NULL,
    hypothesis     text        NOT NULL,
    method         text        NOT NULL,
    observations   text        NOT NULL DEFAULT '',
    result         text        NOT NULL DEFAULT '',
    status         text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'concluded')),
    created_by     text        NOT NULL,
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    CHECK (status = 'open' OR result <> '')
);

CREATE TABLE lab.findings (
    id            uuid        PRIMARY KEY,
    experiment_id uuid        NOT NULL REFERENCES lab.experiments (id),
    title         text        NOT NULL,
    cwe           text        NOT NULL DEFAULT '' CHECK (cwe = '' OR cwe ~ '^CWE-[0-9]{1,4}$'),
    severity      text        NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    cvss_vector   text        NOT NULL DEFAULT '',
    description   text        NOT NULL,
    mitigation    text        NOT NULL DEFAULT '',
    verification  text        NOT NULL DEFAULT '',
    status        text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'mitigated', 'verified')),
    created_by    text        NOT NULL,
    created_at    timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL,
    CHECK (status = 'open' OR mitigation <> ''),
    CHECK (status <> 'verified' OR verification <> '')
);
CREATE INDEX findings_experiment ON lab.findings (experiment_id);

-- Audit trail (same layout and append-only rules as every service) --------
CREATE TABLE lab.audit_log (
    seq           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id            uuid        NOT NULL UNIQUE,
    ts            timestamptz NOT NULL,
    actor_type    text        NOT NULL CHECK (actor_type IN ('user', 'agent', 'system')),
    actor_id      text        NOT NULL,
    actor_name    text        NOT NULL DEFAULT '',
    action        text        NOT NULL,
    resource_type text        NOT NULL DEFAULT '',
    resource_id   text        NOT NULL DEFAULT '',
    project_id    uuid,
    outcome       text        NOT NULL CHECK (outcome IN ('success', 'denied', 'failed')),
    request_id    text        NOT NULL DEFAULT '',
    details       jsonb       NOT NULL DEFAULT '{}',
    prev_hash     bytea       NOT NULL,
    hash          bytea       NOT NULL
);
CREATE INDEX audit_log_resource ON lab.audit_log (resource_type, resource_id);
CREATE FUNCTION lab.audit_log_is_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'lab.audit_log is append-only';
END
$$;
CREATE TRIGGER audit_log_no_update_or_delete BEFORE UPDATE OR DELETE ON lab.audit_log
    FOR EACH ROW EXECUTE FUNCTION lab.audit_log_is_append_only();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON lab.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION lab.audit_log_is_append_only();

-- Transactional outbox ------------------------------------------------------
CREATE TABLE lab.outbox (
    id           uuid        PRIMARY KEY,
    subject      text        NOT NULL,
    event_type   text        NOT NULL,
    payload      bytea       NOT NULL,
    headers      jsonb       NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz
);
CREATE INDEX outbox_unpublished ON lab.outbox (created_at) WHERE published_at IS NULL;

-- Runtime privileges ----------------------------------------------------------
GRANT SELECT, INSERT, UPDATE ON lab.environments, lab.experiments, lab.findings TO pf_lab;
GRANT SELECT, INSERT ON lab.audit_log TO pf_lab;
GRANT SELECT, INSERT, UPDATE ON lab.outbox TO pf_lab;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA lab TO pf_lab;
