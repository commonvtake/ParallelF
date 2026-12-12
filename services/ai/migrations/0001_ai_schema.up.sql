-- pf-aid: investigations, their step log, and an append-only audit chain.
-- Runs as pf_ai_owner; the service connects as pf_ai.

CREATE TABLE ai.investigations (
    id                uuid        PRIMARY KEY,
    incident_id       uuid        NOT NULL,
    engine            text        NOT NULL CHECK (engine IN ('offline', 'claude')),
    model             text        NOT NULL DEFAULT '',
    status            text        NOT NULL CHECK (status IN
                          ('queued', 'running', 'validated', 'needs_review', 'budget_exceeded', 'failed')),
    error             text        NOT NULL DEFAULT '',
    report            jsonb,
    validation        jsonb,
    tool_calls        integer     NOT NULL DEFAULT 0,
    input_tokens      integer     NOT NULL DEFAULT 0,
    output_tokens     integer     NOT NULL DEFAULT 0,
    bytes_sent        bigint      NOT NULL DEFAULT 0,
    requested_by      text        NOT NULL,
    requested_by_name text        NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL,
    started_at        timestamptz,
    finished_at       timestamptz,
    approved_by       text,
    approved_by_name  text,
    approved_at       timestamptz,
    approval_note     text,
    CHECK ((approved_at IS NULL) = (approved_by IS NULL)),
    CHECK (approved_at IS NULL OR status = 'validated')
);
CREATE INDEX investigations_incident ON ai.investigations (incident_id, created_at DESC);
CREATE INDEX investigations_created ON ai.investigations (created_at DESC);

CREATE TABLE ai.steps (
    investigation_id uuid        NOT NULL REFERENCES ai.investigations (id) ON DELETE CASCADE,
    seq              integer     NOT NULL,
    kind             text        NOT NULL CHECK (kind IN ('tool', 'model')),
    name             text        NOT NULL,
    arguments        jsonb       NOT NULL DEFAULT '{}',
    output_sha256    text        NOT NULL DEFAULT '',
    evidence_ids     text[]      NOT NULL DEFAULT '{}',
    error            text        NOT NULL DEFAULT '',
    duration_ms      integer     NOT NULL DEFAULT 0,
    input_tokens     integer     NOT NULL DEFAULT 0,
    output_tokens    integer     NOT NULL DEFAULT 0,
    bytes_sent       integer     NOT NULL DEFAULT 0,
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (investigation_id, seq)
);

CREATE TABLE ai.audit_log (
    seq           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id            uuid        NOT NULL UNIQUE,
    ts            timestamptz NOT NULL,
    actor_type    text        NOT NULL CHECK (actor_type IN ('user', 'agent', 'system')),
    actor_id      text        NOT NULL,
    actor_name    text        NOT NULL DEFAULT '',
    action        text        NOT NULL,
    resource_type text        NOT NULL DEFAULT '',
    resource_id   text        NOT NULL DEFAULT '',
    outcome       text        NOT NULL CHECK (outcome IN ('success', 'denied', 'failed')),
    request_id    text        NOT NULL DEFAULT '',
    details       jsonb       NOT NULL DEFAULT '{}',
    prev_hash     bytea       NOT NULL,
    hash          bytea       NOT NULL
);
CREATE INDEX audit_log_resource ON ai.audit_log (resource_type, resource_id);
CREATE FUNCTION ai.audit_log_is_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ai.audit_log is append-only';
END
$$;
CREATE TRIGGER audit_log_no_update_or_delete BEFORE UPDATE OR DELETE ON ai.audit_log
    FOR EACH ROW EXECUTE FUNCTION ai.audit_log_is_append_only();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON ai.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION ai.audit_log_is_append_only();

GRANT SELECT, INSERT, UPDATE ON ai.investigations TO pf_ai;
GRANT SELECT, INSERT ON ai.steps, ai.audit_log TO pf_ai;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA ai TO pf_ai;
