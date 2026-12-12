#!/usr/bin/env bash
# After `terraform destroy`: lists anything that still costs money.
#
#   make aws-verify-clean [REGION=us-east-2] [PROJECT=parallelf]
#
# Fails if any resource tagged project=<PROJECT> remains, or if the account
# has unattached Elastic IPs, unattached EBS volumes, or snapshots tagged for
# the project in the region.
set -euo pipefail
region="${REGION:-us-east-2}"
project="${PROJECT:-parallelf}"
left=0

tagged=$(aws resourcegroupstaggingapi get-resources --region "$region" \
  --tag-filters "Key=project,Values=$project" --query 'ResourceTagMappingList[].ResourceARN' --output text)
# The tagging API keeps terminated instances for a while; keep only live ones.
live=""
for arn in $tagged; do
  case "$arn" in
    arn:aws:ec2:*:instance/*)
      id=${arn##*/}
      state=$(aws ec2 describe-instances --region "$region" --instance-ids "$id" \
        --query 'Reservations[].Instances[].State.Name' --output text 2>/dev/null || echo gone)
      [ "$state" = terminated ] || [ "$state" = gone ] || live="$live $arn"
      ;;
    *) live="$live $arn" ;;
  esac
done
if [ -n "${live// /}" ]; then
  echo "Resources still tagged project=$project:"; for a in $live; do echo "  $a"; done; left=1
fi

eips=$(aws ec2 describe-addresses --region "$region" --query 'Addresses[?AssociationId==null].PublicIp' --output text)
[ -z "$eips" ] || { echo "Unattached Elastic IPs (billed hourly): $eips"; left=1; }

vols=$(aws ec2 describe-volumes --region "$region" --filters Name=status,Values=available --query 'Volumes[].VolumeId' --output text)
[ -z "$vols" ] || { echo "Unattached EBS volumes: $vols"; left=1; }

snaps=$(aws ec2 describe-snapshots --region "$region" --owner-ids self \
  --filters "Name=tag:project,Values=$project" --query 'Snapshots[].SnapshotId' --output text)
[ -z "$snaps" ] || { echo "Snapshots tagged project=$project: $snaps"; left=1; }

if [ "$left" -eq 0 ]; then
  echo "clean: nothing tagged project=$project, no unattached Elastic IPs, volumes or tagged snapshots in $region"
fi
exit "$left"
