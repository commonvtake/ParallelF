# Backup job image for the Helm chart: pg_dump plus age.
#
#   docker build -f deploy/docker/backup.Dockerfile .
FROM postgres:17-alpine
RUN apk add --no-cache age
COPY scripts/ops/k8s-backup.sh /usr/local/bin/pf-backup
USER 70:70
ENTRYPOINT ["/bin/sh", "/usr/local/bin/pf-backup"]
