# Backup job image for the Helm chart: pg_dump plus age.
#
#   docker build -f deploy/docker/backup.Dockerfile .
FROM postgres:17-alpine
# gosu (the base image's root-to-postgres switch) is never needed here and
# was built with an old Go toolchain; the image scan flagged it.
RUN apk add --no-cache age && rm -f /usr/local/bin/gosu
COPY scripts/ops/k8s-backup.sh /usr/local/bin/pf-backup
USER 70:70
ENTRYPOINT ["/bin/sh", "/usr/local/bin/pf-backup"]
