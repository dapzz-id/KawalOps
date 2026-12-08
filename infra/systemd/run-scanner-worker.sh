#!/usr/bin/env bash
# ==============================================================================
# KawalOps Ephemeral Scanner Worker Runner (Native Bare-Metal Linux)
# Isolates `concurrency = 1` scanner runs via Linux cgroups v2 (`systemd-run`)
# without Docker or container daemons on the 4 GB Bootstrap VPS.
# ==============================================================================
set -euo pipefail

JOB_ID="${1:-manual}"
TENANT_ID="${2:-}"
TIMEOUT_SECS="${SCANNER_TIMEOUT_SECONDS:-600}"
WORKER_BIN="${SCANNER_RUNNER_BIN:-/opt/kawalops/backend/target/release/kawalops-backend}"

if [[ -z "${TENANT_ID}" ]]; then
  echo "Usage: $0 <job-id> <tenant-id>" >&2
  exit 64
fi

exec systemd-run \
  --unit="kawalops-scanner-${JOB_ID}" \
  --wait \
  --collect \
  --property=MemoryAccounting=true \
  --property=MemoryMax=1G \
  --property=MemorySwapMax=0 \
  --property=CPUAccounting=true \
  --property=CPUQuota=200% \
  --property=RuntimeMaxSec="${TIMEOUT_SECS}s" \
  --property=DynamicUser=yes \
  --property=NoNewPrivileges=yes \
  --property=PrivateTmp=yes \
  --property=ProtectSystem=strict \
  --property=ProtectHome=yes \
  --setenv="SCANNER_MAX_CONCURRENCY=1" \
  "${WORKER_BIN}" --run-scanner-job "${JOB_ID}" --tenant-id "${TENANT_ID}"
