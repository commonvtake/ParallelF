# ParallelF developer tasks. Run `make help` for the list.

SHELL := /bin/sh
.DEFAULT_GOAL := help

# Local settings and generated secrets (created by `make init`).
-include .env
export

COMPOSE := docker compose --env-file .env -f deploy/compose/compose.yaml
DASHBOARD := web/dashboard
MIGRATE_IMAGE := migrate/migrate:v4.18.3

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# --- Local stack -------------------------------------------------------------

.PHONY: init
init: ## Create .env with generated secrets (keeps an existing .env)
	@scripts/dev/init-env.sh

.PHONY: up
up: init ## Build and start the whole stack, then wait until it is ready
	$(COMPOSE) up --build --detach
	@scripts/dev/wait-for-stack.sh

.PHONY: down
down: ## Stop the stack (data is kept)
	$(COMPOSE) --profile obs down

.PHONY: clean
clean: ## Stop the stack and delete its data volumes
	$(COMPOSE) down --volumes --remove-orphans

.PHONY: ps
ps: ## Show the state of every container
	$(COMPOSE) ps --all

.PHONY: logs
logs: ## Follow the logs of every service
	$(COMPOSE) logs --follow --tail 100

.PHONY: verify
verify: ## Smoke-test the running stack (needs only curl)
	@scripts/dev/verify.sh

.PHONY: verify-cloud
verify-cloud: ## One host, one VM: create, run, ping, stop, start and delete a CirrOS VM
	@python3 scripts/dev/verify_cloud.py

.PHONY: token
token: ## Print an access token for a development user (AS=owner|viewer)
	@scripts/dev/token.sh $(or $(AS),owner)

.PHONY: psql
psql: ## Open psql in the database container as the superuser
	$(COMPOSE) exec postgres psql -U postgres -d parallelf

.PHONY: migrate
migrate: ## Apply pending migrations to the running database
	$(COMPOSE) run --rm db-init
	$(COMPOSE) run --rm migrate-core
	$(COMPOSE) run --rm migrate-cloud
	$(COMPOSE) run --rm migrate-vpn
	$(COMPOSE) run --rm migrate-netguard
	$(COMPOSE) run --rm migrate-lab
	$(COMPOSE) run --rm migrate-ai

# --- Compute host (ParallelF Cloud) -----------------------------------------

AGENT_BIN := bin/pf-node-agent

.PHONY: cloud-host-setup
cloud-host-setup: ## Install KVM, libvirt, QEMU and genisoimage on this host (sudo)
	sudo scripts/dev/cloud-host-setup.sh

.PHONY: agent-build
agent-build: ## Build the node agent into bin/
	CGO_ENABLED=0 go build -trimpath -o $(AGENT_BIN) ./services/node-agent/cmd/pf-node-agent

.PHONY: agent-check
agent-check: agent-build ## Show which runtimes the agent can use on this host
	sudo env PF_AGENT_CLOUD_URL=http://localhost:9102 $(AGENT_BIN) -check

.PHONY: agent
agent: agent-build ## Run the node agent in the foreground (Ctrl-C stops it; workloads keep running)
	sudo env PF_AGENT_CLOUD_URL=http://localhost:9102 PF_AGENT_JOIN_TOKEN=$(PF_CLOUD_JOIN_TOKEN) \
		PF_LOG_LEVEL=$(PF_LOG_LEVEL) $(AGENT_BIN)

.PHONY: agent-install
agent-install: agent-build ## Install and start the node agent as a systemd service
	sudo env PF_CLOUD_JOIN_TOKEN=$(PF_CLOUD_JOIN_TOKEN) scripts/dev/agent-install.sh $(AGENT_BIN)

.PHONY: agent-uninstall
agent-uninstall: ## Stop and remove the agent service (workloads keep running)
	-sudo systemctl disable --now pf-node-agent
	sudo rm -f /etc/systemd/system/pf-node-agent.service /usr/local/bin/pf-node-agent
	sudo systemctl daemon-reload

# --- VPN gateway (ParallelF VPN) ----------------------------------------------

WG_AGENT_BIN := bin/pf-wg-agent

.PHONY: vpn-gateway-setup
vpn-gateway-setup: ## Install WireGuard tools, nftables and conntrack on this host (sudo)
	sudo scripts/dev/vpn-gateway-setup.sh

.PHONY: wg-agent-build
wg-agent-build: ## Build the WireGuard gateway agent into bin/
	CGO_ENABLED=0 go build -trimpath -o $(WG_AGENT_BIN) ./services/vpn-agent/cmd/pf-wg-agent

.PHONY: wg-agent-check
wg-agent-check: wg-agent-build ## Check that wg, ip and nft work for the gateway agent
	sudo env PF_WGA_VPN_URL=http://localhost:9103 $(WG_AGENT_BIN) -check

.PHONY: wg-agent
wg-agent: wg-agent-build ## Run the gateway agent in the foreground (Ctrl-C stops it; tunnels stay up)
	sudo env PF_WGA_VPN_URL=http://localhost:9103 PF_WGA_JOIN_TOKEN=$(PF_VPN_JOIN_TOKEN) \
		PF_LOG_LEVEL=$(PF_LOG_LEVEL) $(WG_AGENT_BIN)

.PHONY: wg-agent-install
wg-agent-install: wg-agent-build ## Install and start the gateway agent as a systemd service
	sudo env PF_VPN_JOIN_TOKEN=$(PF_VPN_JOIN_TOKEN) scripts/dev/wg-agent-install.sh $(WG_AGENT_BIN)

.PHONY: wg-agent-uninstall
wg-agent-uninstall: ## Stop and remove the gateway agent, its interface and firewall table
	-sudo systemctl disable --now pf-wg-agent
	-sudo ip link delete wg-pf0
	-sudo nft delete table inet parallelf_vpn
	sudo rm -f /etc/systemd/system/pf-wg-agent.service /usr/local/bin/pf-wg-agent
	sudo systemctl daemon-reload

.PHONY: verify-vpn
verify-vpn: ## One gateway, one device: enrol, connect, activate, deny, revoke (uses sudo for the namespace)
	@python3 scripts/dev/verify_vpn.py

# --- Network sensor (ParallelF NetGuard) ----------------------------------------

NG_SENSOR_BIN := bin/pf-ng-sensor

.PHONY: ng-sensor-setup
ng-sensor-setup: ## Install Suricata on this host and disable its own service (sudo)
	sudo scripts/dev/ng-sensor-setup.sh

.PHONY: ng-sensor-build
ng-sensor-build: ## Build the network sensor into bin/
	CGO_ENABLED=0 go build -trimpath -o $(NG_SENSOR_BIN) ./services/netguard-sensor/cmd/pf-ng-sensor

.PHONY: ng-sensor-check
ng-sensor-check: ng-sensor-build ## Show the Suricata version and the interfaces the sensor would monitor
	sudo env PF_NGS_NETGUARD_URL=http://localhost:9104 $(NG_SENSOR_BIN) -check

.PHONY: ng-sensor
ng-sensor: ng-sensor-build ## Run the sensor in the foreground (Ctrl-C stops it and Suricata)
	sudo env PF_NGS_NETGUARD_URL=http://localhost:9104 PF_NGS_JOIN_TOKEN=$(PF_NG_JOIN_TOKEN) \
		PF_LOG_LEVEL=$(PF_LOG_LEVEL) $(NG_SENSOR_BIN)

.PHONY: ng-sensor-install
ng-sensor-install: ng-sensor-build ## Install and start the sensor as a systemd service
	sudo env PF_NG_JOIN_TOKEN=$(PF_NG_JOIN_TOKEN) scripts/dev/ng-sensor-install.sh $(NG_SENSOR_BIN)

.PHONY: ng-sensor-uninstall
ng-sensor-uninstall: ## Stop and remove the sensor service (Suricata stops with it)
	-sudo systemctl disable --now pf-ng-sensor
	sudo rm -f /etc/systemd/system/pf-ng-sensor.service /usr/local/bin/pf-ng-sensor
	sudo systemctl daemon-reload

.PHONY: verify-netguard
verify-netguard: ## IDS canary, port scan, DNS anomaly, attribution, triage and evidence over the VPN (sudo for the namespace)
	@python3 scripts/dev/verify_netguard.py

# --- Security Lab ----------------------------------------------------------------

.PHONY: lab-targets
lab-targets: ## Build the educational targets in the mitigation matrix and run their exploit-checks (no network)
	scripts/lab/run-targets.sh

.PHONY: backup-key
backup-key: ## Create an age key pair for backups (private key outside the repository) and print the recipient
	@mkdir -p $(HOME)/.config/parallelf && chmod 700 $(HOME)/.config/parallelf
	@test -f $(HOME)/.config/parallelf/backup.agekey || age-keygen -o $(HOME)/.config/parallelf/backup.agekey 2>/dev/null
	@echo "Private key: $(HOME)/.config/parallelf/backup.agekey (keep a copy offline; it is the only way to restore)"
	@echo "Add to .env: PF_BACKUP_AGE_RECIPIENT=$$(age-keygen -y $(HOME)/.config/parallelf/backup.agekey)"

.PHONY: backup
backup: ## Encrypted pg_dump of every schema into backups/<timestamp>/ (needs PF_BACKUP_AGE_RECIPIENT)
	@scripts/ops/backup.sh

.PHONY: restore
restore: ## Restore BACKUP=backups/<timestamp> (needs PF_BACKUP_AGE_IDENTITY); see docs/runbooks/restore.md
	@scripts/ops/restore.sh "$(BACKUP)"

.PHONY: restore-drill
restore-drill: ## Back up, destroy the database volume, restore, and prove nothing was lost (destructive)
	@python3 scripts/dev/restore_drill.py

# --- Kubernetes (k3s, lab-prod) ------------------------------------------------
K8S_NS ?= parallelf
HELM_FILES = deploy/helm/parallelf/files

.PHONY: helm-files
helm-files: ## Copy migrations, the realm and the db-init script into the chart (generated, not committed)
	@rm -rf $(HELM_FILES) && mkdir -p $(HELM_FILES)/init $(HELM_FILES)/realm
	@for svc in core cloud vpn netguard lab ai; do mkdir -p $(HELM_FILES)/migrations/$$svc && cp services/$$svc/migrations/*.up.sql $(HELM_FILES)/migrations/$$svc/; done
	@cp deploy/postgres/init/10-roles-and-schemas.sh $(HELM_FILES)/init/
	@cp deploy/keycloak/realm/parallelf-realm.json $(HELM_FILES)/realm/
	@echo "chart files refreshed in $(HELM_FILES)"

.PHONY: k8s-apparmor
k8s-apparmor: ## Load the parallelf-default AppArmor profile on this node (PostgreSQL needs it on Ubuntu 24.04 + k3s)
	sudo apparmor_parser -r -W deploy/apparmor/parallelf-default

.PHONY: k8s-namespace
k8s-namespace: ## Create the namespace with Pod Security "restricted" enforced
	kubectl create namespace $(K8S_NS) --dry-run=client -o yaml | kubectl apply -f -
	kubectl label --overwrite namespace $(K8S_NS) pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/warn=restricted

.PHONY: k8s-secret
k8s-secret: ## Create or update the Secret parallelf-env from .env
	kubectl -n $(K8S_NS) create secret generic parallelf-env --from-env-file=.env --dry-run=client -o yaml | kubectl apply -f -

.PHONY: deploy-labprod
deploy-labprod: helm-files k8s-apparmor k8s-namespace k8s-secret ## Install or upgrade the chart (VALUES=deploy/helm/values-labprod.yaml) and wait until ready
	helm upgrade --install parallelf deploy/helm/parallelf -n $(K8S_NS) -f $(or $(VALUES),deploy/helm/values-labprod.yaml)
	scripts/ops/k8s-wait.sh $(K8S_NS) 600

# --- AWS cloud-demo (Terraform) ------------------------------------------------
TF_DIR = deploy/terraform/envs/aws-demo
REGION ?= us-east-2

.PHONY: aws-up
aws-up: ## Create the AWS demo (needs AWS credentials and TF_VAR_budget_email); prints the WireGuard endpoint
	terraform -chdir=$(TF_DIR) init -upgrade
	terraform -chdir=$(TF_DIR) apply -var region=$(REGION)

.PHONY: aws-down
aws-down: ## Destroy the AWS demo, then check nothing billable is left
	terraform -chdir=$(TF_DIR) destroy -var region=$(REGION)
	@REGION=$(REGION) scripts/ops/aws-verify-clean.sh

.PHONY: aws-verify-clean
aws-verify-clean: ## List anything tagged project=parallelf, unattached Elastic IPs, volumes or snapshots
	@REGION=$(REGION) scripts/ops/aws-verify-clean.sh

.PHONY: tf-check
tf-check: ## terraform fmt and validate, tflint, trivy config (the CI "Ops" checks)
	terraform fmt -check -recursive deploy/terraform
	terraform -chdir=$(TF_DIR) init -backend=false -input=false
	terraform -chdir=$(TF_DIR) validate
	cd deploy/terraform && tflint --init && tflint --recursive
	trivy config --exit-code 1 --severity HIGH,CRITICAL deploy/terraform

.PHONY: obs-up
obs-up: init ## Start Prometheus (localhost:9090) and Grafana (localhost:3001) next to the stack
	$(COMPOSE) --profile obs up --detach prometheus grafana

PROMTOOL = docker run --rm --entrypoint /bin/promtool -v $(CURDIR)/deploy/observability/prometheus:/p:ro -w /p/tests prom/prometheus:v3.5.0

.PHONY: obs-check
obs-check: ## Check the Prometheus config and unit-test the alert rules (promtool, in Docker)
	$(PROMTOOL) check config --syntax-only /p/prometheus.yml
	$(PROMTOOL) check rules /p/rules/parallelf.yml
	$(PROMTOOL) test rules /p/tests/parallelf_test.yml

.PHONY: verify-obs
verify-obs: ## Every service scraped, dashboards provisioned, and ServiceDown fires when pf-cloudd stops (run after obs-up)
	@python3 scripts/dev/verify_obs.py

.PHONY: verify-ai
verify-ai: ## Investigate the verify-netguard incident, check every citation, approve the report (run after verify-netguard)
	@python3 scripts/dev/verify_ai.py

.PHONY: verify-lab
verify-lab: ## Start a lab environment, prove its isolation from NetGuard telemetry, record a finding, destroy it
	@python3 scripts/dev/verify_lab.py

# --- Code generation ---------------------------------------------------------

.PHONY: gen
gen: gen-proto gen-api ## Regenerate all generated code

.PHONY: gen-proto
gen-proto: ## Generate Go code from the Protobuf event schemas (needs buf)
	buf generate

.PHONY: gen-api
gen-api: ## Generate TypeScript types from the OpenAPI contract
	cd $(DASHBOARD) && pnpm run gen:api

# --- Checks ------------------------------------------------------------------

.PHONY: lint
lint: lint-go lint-python lint-web lint-contracts ## Run every linter

.PHONY: lint-go
lint-go: ## Lint Go (needs golangci-lint v2)
	go vet ./...
	golangci-lint run

.PHONY: lint-python
lint-python: ## Lint, format-check and type-check Python
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy

.PHONY: lint-web
lint-web: ## Lint, format-check and type-check the dashboard
	cd $(DASHBOARD) && pnpm run lint && pnpm run format:check && pnpm run typecheck

.PHONY: lint-contracts
lint-contracts: ## Lint the Protobuf and OpenAPI contracts (needs buf and npx)
	buf lint
	buf format --diff --exit-code
	npx --yes @redocly/cli@2 lint api/openapi/parallelf.v1.yaml

.PHONY: test
test: test-go test-python test-web ## Run every unit test suite

.PHONY: test-go
test-go: ## Go unit tests (store tests need PF_TEST_DATABASE_URL, else they skip)
	go test -race -count=1 ./...

.PHONY: test-go-db
test-go-db: ## Go tests including the PostgreSQL store tests, against the running stack
	PF_TEST_DATABASE_URL="postgres://pf_core:$(PF_CORE_DB_PASSWORD)@localhost:$(PF_POSTGRES_HOST_PORT)/parallelf?sslmode=disable" \
	PF_TEST_CLOUD_DATABASE_URL="postgres://pf_cloud:$(PF_CLOUD_DB_PASSWORD)@localhost:$(PF_POSTGRES_HOST_PORT)/parallelf?sslmode=disable" \
	PF_TEST_VPN_DATABASE_URL="postgres://pf_vpn:$(PF_VPN_DB_PASSWORD)@localhost:$(PF_POSTGRES_HOST_PORT)/parallelf?sslmode=disable" \
	PF_TEST_ADMIN_DATABASE_URL="postgres://postgres:$(POSTGRES_PASSWORD)@localhost:$(PF_POSTGRES_HOST_PORT)/parallelf?sslmode=disable" \
		go test -race -count=1 ./...

.PHONY: test-python
test-python: ## Python unit tests
	uv run pytest

.PHONY: test-web
test-web: ## Dashboard unit tests
	cd $(DASHBOARD) && pnpm run test

.PHONY: test-integration
test-integration: ## API integration tests against the running stack
	uv run pytest tests/integration

.PHONY: chaos
chaos: ## DISRUPTIVE: restart PostgreSQL under writes, kill pf-cloudd and the node agent mid-provision (RUNS=n)
	@python3 scripts/dev/chaos.py

.PHONY: check-threats
check-threats: ## Every STRIDE threat maps to existing tests; static invariants hold
	@uv run python scripts/ci/check_threats.py

.PHONY: load-test
load-test: ## k6: RATE (50) authenticated reads per second for DURATION (60s); fails above p95 300 ms or 1% errors
	docker run --rm --network host -e PF_TOKEN="$$(scripts/dev/token.sh owner)" -e RATE=$(or $(RATE),50) \
	  -e DURATION=$(or $(DURATION),60s) -v $(CURDIR)/scripts/load:/load:ro grafana/k6:1.0.0 run --quiet /load/reads.js

.PHONY: test-e2e
test-e2e: ## Browser end-to-end tests against the running stack
	cd $(DASHBOARD) && pnpm exec playwright test

.PHONY: screenshots
screenshots: ## Capture README screenshots into docs/images (stack, compute node; Grafana needs obs-up). SHOTS=grafana for one
	mkdir -p $(or $(SHOT_DIR),docs/images)
	cd $(DASHBOARD) && PF_SCREENSHOT_DIR=$(abspath $(or $(SHOT_DIR),docs/images)) \
	  pnpm exec playwright test screenshots $(if $(SHOTS),--grep "$(SHOTS)")

.PHONY: setup
setup: ## Install Python and dashboard dependencies for local development
	uv sync --all-packages
	cd $(DASHBOARD) && pnpm install --frozen-lockfile
