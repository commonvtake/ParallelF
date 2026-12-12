#!/bin/sh
# Creates the per-service roles and schemas. Idempotent: safe to run on
# every start, so services added later get their roles in an existing
# database too.
#
# Run by the Compose "db-init" service and by CI against a service
# container. Connection settings come from the standard PG* variables.
#
# For every service <svc> (core, cloud, vpn, netguard, lab, ai):
#   pf_<svc>_owner  owns schema "<svc>"; used only to run migrations
#   pf_<svc>        runtime role; DML only, granted per table by migrations
set -eu

: "${PF_CORE_OWNER_DB_PASSWORD:?must be set}"
: "${PF_CORE_DB_PASSWORD:?must be set}"
: "${PF_CLOUD_OWNER_DB_PASSWORD:?must be set}"
: "${PF_CLOUD_DB_PASSWORD:?must be set}"
: "${PF_VPN_OWNER_DB_PASSWORD:?must be set}"
: "${PF_VPN_DB_PASSWORD:?must be set}"
: "${PF_NETGUARD_OWNER_DB_PASSWORD:?must be set}"
: "${PF_NETGUARD_DB_PASSWORD:?must be set}"
: "${PF_LAB_OWNER_DB_PASSWORD:?must be set}"
: "${PF_LAB_DB_PASSWORD:?must be set}"
: "${PF_AI_OWNER_DB_PASSWORD:?must be set}"
: "${PF_AI_DB_PASSWORD:?must be set}"

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER:-postgres}" \
  --dbname "${POSTGRES_DB:-parallelf}" \
  -v core_owner_pw="$PF_CORE_OWNER_DB_PASSWORD" \
  -v core_runtime_pw="$PF_CORE_DB_PASSWORD" \
  -v cloud_owner_pw="$PF_CLOUD_OWNER_DB_PASSWORD" \
  -v cloud_runtime_pw="$PF_CLOUD_DB_PASSWORD" \
  -v vpn_owner_pw="$PF_VPN_OWNER_DB_PASSWORD" \
  -v vpn_runtime_pw="$PF_VPN_DB_PASSWORD" \
  -v netguard_owner_pw="$PF_NETGUARD_OWNER_DB_PASSWORD" \
  -v netguard_runtime_pw="$PF_NETGUARD_DB_PASSWORD" \
  -v lab_owner_pw="$PF_LAB_OWNER_DB_PASSWORD" \
  -v lab_runtime_pw="$PF_LAB_DB_PASSWORD" \
  -v ai_owner_pw="$PF_AI_OWNER_DB_PASSWORD" \
  -v ai_runtime_pw="$PF_AI_DB_PASSWORD" <<'SQL'
-- Nobody creates objects in "public"; every service works in its own schema.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- core -----------------------------------------------------------------------
SELECT format('CREATE ROLE pf_core_owner LOGIN PASSWORD %L', :'core_owner_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_core_owner') \gexec
SELECT format('CREATE ROLE pf_core LOGIN PASSWORD %L', :'core_runtime_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_core') \gexec

CREATE SCHEMA IF NOT EXISTS core AUTHORIZATION pf_core_owner;
GRANT USAGE ON SCHEMA core TO pf_core;
ALTER ROLE pf_core_owner SET search_path = core;
ALTER ROLE pf_core SET search_path = core;

-- cloud ----------------------------------------------------------------------
SELECT format('CREATE ROLE pf_cloud_owner LOGIN PASSWORD %L', :'cloud_owner_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_cloud_owner') \gexec
SELECT format('CREATE ROLE pf_cloud LOGIN PASSWORD %L', :'cloud_runtime_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_cloud') \gexec

CREATE SCHEMA IF NOT EXISTS cloud AUTHORIZATION pf_cloud_owner;
GRANT USAGE ON SCHEMA cloud TO pf_cloud;
ALTER ROLE pf_cloud_owner SET search_path = cloud;
ALTER ROLE pf_cloud SET search_path = cloud;

-- vpn ------------------------------------------------------------------------
SELECT format('CREATE ROLE pf_vpn_owner LOGIN PASSWORD %L', :'vpn_owner_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_vpn_owner') \gexec
SELECT format('CREATE ROLE pf_vpn LOGIN PASSWORD %L', :'vpn_runtime_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_vpn') \gexec

CREATE SCHEMA IF NOT EXISTS vpn AUTHORIZATION pf_vpn_owner;
GRANT USAGE ON SCHEMA vpn TO pf_vpn;
ALTER ROLE pf_vpn_owner SET search_path = vpn;
ALTER ROLE pf_vpn SET search_path = vpn;

-- netguard -------------------------------------------------------------------
-- pf_netguard also reads the cloud and vpn outboxes (granted by those
-- services' migrations), so it must exist before they run.
SELECT format('CREATE ROLE pf_netguard_owner LOGIN PASSWORD %L', :'netguard_owner_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_netguard_owner') \gexec
SELECT format('CREATE ROLE pf_netguard LOGIN PASSWORD %L', :'netguard_runtime_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_netguard') \gexec

CREATE SCHEMA IF NOT EXISTS netguard AUTHORIZATION pf_netguard_owner;
GRANT USAGE ON SCHEMA netguard TO pf_netguard;
ALTER ROLE pf_netguard_owner SET search_path = netguard;
ALTER ROLE pf_netguard SET search_path = netguard;

-- lab ------------------------------------------------------------------------
SELECT format('CREATE ROLE pf_lab_owner LOGIN PASSWORD %L', :'lab_owner_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_lab_owner') \gexec
SELECT format('CREATE ROLE pf_lab LOGIN PASSWORD %L', :'lab_runtime_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_lab') \gexec

CREATE SCHEMA IF NOT EXISTS lab AUTHORIZATION pf_lab_owner;
GRANT USAGE ON SCHEMA lab TO pf_lab;
ALTER ROLE pf_lab_owner SET search_path = lab;
ALTER ROLE pf_lab SET search_path = lab;

-- ai -------------------------------------------------------------------------
SELECT format('CREATE ROLE pf_ai_owner LOGIN PASSWORD %L', :'ai_owner_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_ai_owner') \gexec
SELECT format('CREATE ROLE pf_ai LOGIN PASSWORD %L', :'ai_runtime_pw')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pf_ai') \gexec

CREATE SCHEMA IF NOT EXISTS ai AUTHORIZATION pf_ai_owner;
GRANT USAGE ON SCHEMA ai TO pf_ai;
ALTER ROLE pf_ai_owner SET search_path = ai;
ALTER ROLE pf_ai SET search_path = ai;
SQL
