# Deployment and operations

This guide covers running ParallelF beyond the Compose development stack:

- metrics and alerts
- backups and restores
- the Helm chart on k3s (lab-prod)
- the AWS demo
- release images

The design is in [architecture/08-infrastructure.md](architecture/08-infrastructure.md). Where this phase differs, see [ADR-0018](adr/0018-devops-phase-7-stdlib-metrics-k3s-chart-terraform-demo.md).

| What | Command | Checked in CI by |
|---|---|---|
| Prometheus and Grafana next to the stack | `make obs-up` | `make obs-check` (rule unit tests), `make verify-obs` (live) |
| Encrypted backup, restore, drill | `make backup`, `make restore`, `make restore-drill` | `make restore-drill` (destroys and restores the CI database) |
| Helm chart on k3s | `make deploy-labprod` | job *Kubernetes*: real k3s, restricted pods, NetworkPolicy, no-op upgrade, backup |
| AWS demo | `make aws-up`, `make aws-down` | fmt, validate, tflint, `trivy config` (not applied: CI has no AWS account) |
| Release images and chart | push a `vX.Y.Z` tag | the PR pipeline builds and scans the images; publishing runs on a tag |

## Observability

Every Go service serves Prometheus metrics on a separate listener, `:9100`, which is never published. pf-aid serves them on its own port, which the gateway never routes.

| Metric | Labels | From |
|---|---|---|
| `pf_http_requests_total` | listener, method, route, code | every service |
| `pf_http_request_duration_seconds` (histogram) | listener, method, route | every service |
| `pf_build_info`, `pf_process_start_time_seconds`, `go_goroutines`, `go_memstats_heap_alloc_bytes` | service, version | every service |
| `pf_netguard_open_alerts`, `pf_netguard_open_critical_alerts`, `pf_netguard_sensor_last_seen_age_seconds` | — | pf-netguardd (read at scrape time) |
| `pf_lab_environments_active`, `pf_lab_environments_failed` | — | pf-labd |
| `pf_ai_investigations_total`, `pf_ai_model_tokens_total`, `pf_ai_tool_calls_total` | engine, status, direction, tool | pf-aid |

Routes are reduced to a low-cardinality label: ID-like segments become `{id}`, and unmatched paths are labelled `unmatched`.

```sh
make obs-up        # Prometheus http://localhost:9090, Grafana http://localhost:3001 (admin / PF_GRAFANA_ADMIN_PASSWORD)
make verify-obs    # every service scraped, dashboards provisioned, ServiceDown fires when pf-cloudd stops
```

This is `make verify-obs` in CI (run 49001288480):

```text
Scraping
  PASS  all 7 platform services scraped (up == 1) after 12s: ai, cloud, core, gateway, lab, netguard, vpn
  PASS  request counters from gateway, core and ai; gateway p95 for /api/v1/core/me 5 ms
  PASS  domain gauges present (pf_netguard_open_alerts, pf_netguard_open_critical_alerts, pf_lab_environments_active); 3 AI investigations counted
Rules
  PASS  7 alert rules loaded and healthy: ServiceDown, HighErrorRate, SlowRequests, CriticalNetworkAlertOpen, NetworkSensorSilent, LabEnvironmentFailed, AIInvestigationsFailing
Grafana
  PASS  data source healthy; dashboards provisioned from the repository: pf-api-red, pf-overview, pf-security
Alerting
  PASS  pf-cloudd stopped: ServiceDown fired after 70s
  PASS  pf-cloudd started again: the alert resolved after 5s
7 passed, 0 failed
```

Grafana provisions its data source and three dashboards from `deploy/observability/grafana`:

- **Platform overview:** up, rate, 5xx ratio, p95 and versions.
- **API RED by route:** per service.
- **Security signals:** NetGuard alerts and sensor age, Lab environments, AI outcomes, tokens and citation pass rate.

### Alert rules

The rules live in `deploy/observability/prometheus/rules`, with unit tests in `../tests` run by `make obs-check`.

| Alert | Condition |
|---|---|
| ServiceDown | a platform service unscraped for 1 minute |
| HighErrorRate | more than 5% 5xx for 5 minutes, with real traffic |
| SlowRequests | p95 above 1 s for 10 minutes |
| CriticalNetworkAlertOpen | a critical NetGuard alert open for 2 minutes (Lab self-tests close theirs within seconds) |
| NetworkSensorSilent | no sensor report for 5 minutes |
| LabEnvironmentFailed | a Lab environment ended FAILED |
| AIInvestigationsFailing | more than 2 failed or over-budget investigations in an hour |

## Backups

See [runbooks/restore.md](runbooks/restore.md). In short:

- One `pg_dump -Fc` per schema, streamed into `age` for a public key.
- A manifest of SHA-256 sums.
- The restore checks the manifest and restores each schema in one transaction.

In CI (same run), `make restore-drill` gave:

```text
Before
  PASS  marker project drill-1797095986; audit chains: cloud 65, vpn 28, network 28, lab 24, ai 9
Backup
  PASS  backup of 6 schemas in 1s, every file age-encrypted
Disaster
  PASS  stack stopped and the postgres volume deleted
Recovery
  PASS  roles recreated, 6 schemas restored, stack ready: recovery took 47s
After
  PASS  marker project restored; every audit chain verifies with no entry lost: cloud 65, vpn 28, network 28, lab 24, ai 9
5 passed, 0 failed (recovery time 47s; RTO target 1 h)
```

`make restore-drill` deletes the database volume and proves the restore: the marker survives and every audit chain verifies with no entry lost. It also reports the recovery time.

## Kubernetes: the Helm chart (lab-prod)

`deploy/helm/parallelf` deploys:

- PostgreSQL as a StatefulSet.
- db-init and per-service migration Jobs, named by a hash of their content, so an unchanged upgrade touches nothing.
- Keycloak in development mode, with the realm imported from the repository.
- The seven services, the gateway and the dashboard.
- A nightly backup CronJob.

Agents (node agent, gateway agent, sensor) stay systemd services on the node, because they manage the host.

| Property | How |
|---|---|
| Pod Security `restricted` | Numeric non-root users, `RuntimeDefault` seccomp (and a Localhost AppArmor profile for PostgreSQL), no privilege escalation, all capabilities dropped, read-only root filesystems except PostgreSQL and Keycloak |
| Default-deny NetworkPolicies | PostgreSQL only from pods labelled `parallelf.io/postgres-client`. Each service only from its callers. `/metrics` only from a namespace labelled `parallelf.io/monitoring=true`. Egress: DNS and the namespace (pf-aid to the internet on 443 only when `ai.anthropicEgress`) |
| Start-up order without restart storms | Init containers wait for PostgreSQL, for the owner role and for the expected migration version |
| Probes and resources | Startup, readiness and liveness on every container; requests and memory limits |
| Secrets | One Secret from `.env` (`make k8s-secret`), referenced key by key; nothing secret in values |

Install on a single-node k3s (Ubuntu 24.04):

```sh
curl -sfL https://get.k3s.io | INSTALL_K3S_CHANNEL=v1.33 sh -s - --disable traefik
make init && make backup-key          # set backup.recipient in deploy/helm/values-labprod.yaml
make deploy-labprod                   # AppArmor profile, namespace (restricted), Secret, helm upgrade --install, wait
sudo nft -f deploy/systemd/nodeport-wireguard-only.nft   # NodePorts answer on wg-pf0 and loopback only
make vpn-gateway-setup && PF_WGA_VPN_URL=http://127.0.0.1:30103 make wg-agent-install
```

In CI, the *Kubernetes* job runs `scripts/ci/k3s-e2e.sh` on a fresh k3s v1.33.13 (run 49007740497):

```text
== Images
  PASS  9 images built and imported into k3s
== Install
  PASS  helm install: every Deployment, the StatefulSet and every Job ready or complete in 38s (target < 600s)
  PASS  Pod Security "restricted" enforced; every pod admitted and running as non-root
== Smoke test
23 passed, 0 failed
== NetworkPolicy
    np-denied (app=debug): Failed: postgres:5432 - no response
    np-allowed (app=debug,parallelf.io/postgres-client=true): Succeeded: postgres:5432 - accepting connections
  PASS  a debug pod reaches PostgreSQL only with parallelf.io/postgres-client=true
== Upgrade with no changes
  PASS  helm upgrade with the same values left all 17 workloads untouched
== Backup
  PASS  the backup CronJob wrote 6 age-encrypted dumps; core decrypts to a pg_dump archive
Kubernetes checks passed.
```

It then scans all nine images for fixable critical vulnerabilities. That scan found two problems, both now fixed: a critical in the npm that the Node base image bundles (the dashboard image now drops npm and corepack), and an old Go toolchain in the postgres base image's `gosu` (the backup image drops it).

`values-labprod.yaml` exposes the gateway (30800), dashboard (30000), Keycloak (30080) and the agent endpoints (30102–30104) as NodePorts. The nftables table then drops them on every interface except `wg-pf0` and loopback, so a LAN scan of the node sees only UDP 51820.

**AppArmor on Ubuntu 24.04 + k3s.** containerd's default profile there denies signals between a container's own processes. PostgreSQL then cannot stop or checkpoint (CI logged `apparmor="DENIED" operation="signal"`). `make k8s-apparmor` loads `deploy/apparmor/parallelf-default`, which is containerd's profile plus `signal,`, and the chart uses it for PostgreSQL as a Localhost profile, which `restricted` allows.

## AWS demo (Terraform)

`deploy/terraform/envs/aws-demo` creates the following:

| Module | What |
|---|---|
| `network` | VPC `10.50.0.0/16`, one public subnet, internet gateway, **no NAT gateway**, default security group denying everything |
| `node` | Graviton `t4g.medium`, Ubuntu 24.04 from the SSM parameter, IMDSv2 only, encrypted gp3 30 GiB, SSM Session Manager role and **no key pair**. The security group's only ingress is UDP 51820; egress is 443 and 80. cloud-init installs k3s and the chart (GHCR images) and the WireGuard gateway agent |
| `backup-bucket` | Private, versioned, SSE-KMS, Object Lock (governance, 7 days), TLS-only policy, expiring after 30 days |
| `budget` | Monthly budget with e-mail alerts at USD 5 and 10 (actual) and 10 (forecast), filtered by the `project` cost-allocation tag (activate it in the Billing console) |

```sh
export TF_VAR_budget_email=you@example.com      # AWS credentials in the environment as usual
make aws-up REGION=us-east-2                   # prints the WireGuard endpoint and the SSM command
make aws-down REGION=us-east-2                 # destroy, then aws-verify-clean
```

`aws-verify-clean` fails if anything tagged `project=parallelf`, an unattached Elastic IP, an unattached volume or a tagged snapshot remains. CI checks the configuration (fmt, validate, tflint, `trivy config` with the documented exceptions in `.trivyignore` and inline) but has never applied it. Check prices for your region before the first apply. Record the actual demo cost and timings here when you run it.

## Releases

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`:

- Builds the nine images for `linux/amd64` and `linux/arm64` with an SBOM and provenance.
- Pushes them to `ghcr.io/<owner>/parallelf/<name>:X.Y.Z`.
- Scans each one. A fixable critical vulnerability fails the release.
- Signs each one by digest with cosign keyless and attaches build-provenance attestations.
- Pushes the chart to `oci://ghcr.io/<owner>/charts/parallelf`.
- Writes the GitHub release.

The PR pipeline builds the same images for amd64 and scans them (job *Kubernetes*). Publishing, signing and the arm64 build happen only on a tag.

```sh
cosign verify ghcr.io/commonvtake/parallelf/gateway:1.0.0 \
  --certificate-identity-regexp '^https://github.com/commonvtake/ParallelF/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
