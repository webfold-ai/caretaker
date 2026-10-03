#!/usr/bin/env bash
# benchmarks/replication_drift_check.sh
#
# Detect AWS S3 cross-region replication drift between the primary
# bucket and the secondary bucket. Designed to be run by a cron job
# (or the SIEM's scheduled-query layer) every 15 minutes.
#
# Outputs:
#   - exit 0: drift is within SLA (lag < threshold).
#   - exit 2: drift exceeds SLA (alert the SIEM / SNS topic).
#   - exit 3: one of the buckets was unreachable / unauthenticated.
#
# Required: awscli (configured), jq.
#
# Args:
#   --primary <bucket>     e.g. caretaker-evidence-us-west-2 (default)
#   --secondary <bucket>   e.g. caretaker-evidence-us-east-1 (default)
#   --threshold-secs <n>   alert threshold (default 900s = 15 min)
#   --sns-topic <arn>      optional; publish to this topic on alert
#   --dry-run              don't publish; just print
#
# Reads the replication status of every object under the secondary
# bucket, walks back to the same key on the primary bucket, compares
# `LastModified` timestamps. Drift = primary.LastModified - secondary.LastModified.
# An object is "in sync" when drift is below `--threshold-secs`.
#
# Reference: docs/COMPLIANCE.md §5.5 / §11.6.

set -euo pipefail

PRIMARY="${CARETAKER_EVIDENCE_PRIMARY:-caretaker-evidence-us-west-2}"
SECONDARY="${CARETAKER_EVIDENCE_SECONDARY:-caretaker-evidence-us-east-1}"
THRESHOLD_SECS="${CARETAKER_DRIFT_THRESHOLD_SECS:-900}"
SNS_TOPIC=""
DRY_RUN="false"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --primary)
            PRIMARY="$2"
            shift 2
            ;;
        --secondary)
            SECONDARY="$2"
            shift 2
            ;;
        --threshold-secs)
            THRESHOLD_SECS="$2"
            shift 2
            ;;
        --sns-topic)
            SNS_TOPIC="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN="true"
            shift
            ;;
        *)
            echo "unknown arg: $1" >&2
            exit 2
            ;;
    esac
done

if ! command -v aws >/dev/null; then
    echo "aws cli is required" >&2
    exit 3
fi
if ! command -v jq >/dev/null; then
    echo "jq is required" >&2
    exit 3
fi

NOW_EPOCH=$(date -u +%s)
DRIFT_OBJECTS=0
INSPECTED=0

# List the secondary bucket; for each version, find the matching
# primary version. The aws cli doesn't have a direct "replication
# lag" command, so this is the closest we get without an event-rule
# pipeline.
SECONDARY_VERSIONS=$(mktemp)
trap 'rm -f "$SECONDARY_VERSIONS"' EXIT
if ! aws s3api list-object-versions --bucket "$SECONDARY" --output json 2>/dev/null \
    | jq -r '.Versions[]? | "\(.Key)\t\(.VersionId)\t\(.LastModified)"' > "$SECONDARY_VERSIONS"; then
    echo "secondary bucket $SECONDARY unreachable or unauthenticated" >&2
    exit 3
fi

if [[ ! -s "$SECONDARY_VERSIONS" ]]; then
    echo "no objects in secondary bucket; nothing to drift-check" >&2
    exit 0
fi

while IFS=$'\t' read -r key version lastmod; do
    INSPECTED=$((INSPECTED+1))
    primary_lastmod=$(aws s3api head-object \
        --bucket "$PRIMARY" --key "$key" --version-id "$version" \
        --query 'LastModified' --output text 2>/dev/null || echo "")
    if [[ -z "$primary_lastmod" ]]; then
        echo "ALERT: $key version $version missing on primary" >&2
        DRIFT_OBJECTS=$((DRIFT_OBJECTS+1))
        continue
    fi
    secondary_epoch=$(date -u -d "$lastmod" +%s)
    primary_epoch=$(date -u -d "$primary_lastmod" +%s)
    drift=$((secondary_epoch - primary_epoch))
    if (( drift > THRESHOLD_SECS )); then
        echo "DRIFT: $key v$version: ${drift}s behind primary" >&2
        DRIFT_OBJECTS=$((DRIFT_OBJECTS+1))
    fi
done <"$SECONDARY_VERSIONS"

echo "inspected $INSPECTED versions, drift=$DRIFT_OBJECTS (threshold=${THRESHOLD_SECS}s)" >&2

if (( DRIFT_OBJECTS > 0 )); then
    msg="caretaker-evidence cross-region drift: $DRIFT_OBJECTS object(s) lag > ${THRESHOLD_SECS}s [primary=$PRIMARY secondary=$SECONDARY at $(date -u +%FT%TZ)]"
    echo "$msg"
    if [[ -n "$SNS_TOPIC" && "$DRY_RUN" != "true" ]]; then
        aws sns publish --topic-arn "$SNS_TOPIC" --message "$msg" --subject "caretaker-evidence drift" >/dev/null || true
    fi
    exit 2
fi
exit 0
