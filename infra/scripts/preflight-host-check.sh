#!/usr/bin/env bash
# KawalOps — Pemeriksaan Pra-Jalan & Ambang Resource VPS 4 GB (Native Bare-Metal Linux)
# Memverifikasi:
#   1. Kapasitas Swap >= 4 GB (~3800+ MiB efektif)
#   2. Parameter kernel: vm.swappiness=10 dan vm.vfs_cache_pressure=50
#   3. Dukungan Linux cgroups v2 untuk systemd MemoryMax & systemd-run scanner isolation
#   4. Layanan native aktif: postgresql dan nginx
#   5. Pemakaian RAM & Disk NVMe `/` di bawah ambang peringatan scale-up 80%

set -euo pipefail

ALERT_THRESHOLD_PERCENT=80
EXPECTED_SWAPPINESS=10
EXPECTED_VFS_CACHE_PRESSURE=50
MIN_SWAP_MIB=3800

EXIT_STATUS=0

echo "=== KawalOps Native Bare-Metal VPS Pre-Flight & Resource Check ==="

# 1. Verifikasi kapasitas Swap (>= ~4 GB)
TOTAL_SWAP_MIB=$(awk '/SwapTotal/ { printf "%d", $2 / 1024 }' /proc/meminfo)
if [ "${TOTAL_SWAP_MIB}" -lt "${MIN_SWAP_MIB}" ]; then
  echo "[FAIL] Swap total ${TOTAL_SWAP_MIB} MiB (wajib >= ${MIN_SWAP_MIB} MiB / 4 GB)."
  EXIT_STATUS=1
else
  echo "[OK]   Swap total: ${TOTAL_SWAP_MIB} MiB"
fi

# 2. Verifikasi vm.swappiness=10
CURRENT_SWAPPINESS=$(sysctl -n vm.swappiness 2>/dev/null || echo "-1")
if [ "${CURRENT_SWAPPINESS}" -ne "${EXPECTED_SWAPPINESS}" ]; then
  echo "[FAIL] vm.swappiness bernilai ${CURRENT_SWAPPINESS} (wajib ${EXPECTED_SWAPPINESS}). Jalankan: sudo sysctl -w vm.swappiness=10"
  EXIT_STATUS=1
else
  echo "[OK]   vm.swappiness = ${CURRENT_SWAPPINESS}"
fi

# 3. Verifikasi vm.vfs_cache_pressure=50
CURRENT_VFS_PRESSURE=$(sysctl -n vm.vfs_cache_pressure 2>/dev/null || echo "-1")
if [ "${CURRENT_VFS_PRESSURE}" -ne "${EXPECTED_VFS_CACHE_PRESSURE}" ]; then
  echo "[FAIL] vm.vfs_cache_pressure bernilai ${CURRENT_VFS_PRESSURE} (wajib ${EXPECTED_VFS_CACHE_PRESSURE}). Jalankan: sudo sysctl -w vm.vfs_cache_pressure=50"
  EXIT_STATUS=1
else
  echo "[OK]   vm.vfs_cache_pressure = ${CURRENT_VFS_PRESSURE}"
fi

# 4. Verifikasi ketersediaan Linux cgroups v2 untuk systemd MemoryMax & systemd-run
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  echo "[OK]   Linux cgroups v2 aktif ($(cat /sys/fs/cgroup/cgroup.controllers))"
else
  echo "[FAIL] Linux cgroups v2 tidak terdeteksi di /sys/fs/cgroup/cgroup.controllers."
  EXIT_STATUS=1
fi

# 5. Verifikasi layanan native PostgreSQL & Nginx
for svc in postgresql nginx; do
  if systemctl is-active --quiet "${svc}"; then
    echo "[OK]   Service native '${svc}' berstatus active"
  else
    echo "[WARN] Service native '${svc}' belum berstatus active"
    EXIT_STATUS=1
  fi
done

# 6. Periksa utilisasi RAM (< 80% threshold)
MEM_TOTAL_KIB=$(awk '/MemTotal/ { print $2 }' /proc/meminfo)
MEM_AVAIL_KIB=$(awk '/MemAvailable/ { print $2 }' /proc/meminfo)
MEM_USED_PERCENT=$(( (MEM_TOTAL_KIB - MEM_AVAIL_KIB) * 100 / MEM_TOTAL_KIB ))
if [ "${MEM_USED_PERCENT}" -ge "${ALERT_THRESHOLD_PERCENT}" ]; then
  echo "[WARN] Utilisasi RAM ${MEM_USED_PERCENT}% (>= ambang batas alert ${ALERT_THRESHOLD_PERCENT}%)."
  EXIT_STATUS=1
else
  echo "[OK]   Utilisasi RAM: ${MEM_USED_PERCENT}% (< ${ALERT_THRESHOLD_PERCENT}%)"
fi

# 7. Periksa utilisasi Disk NVMe root (< 80% threshold)
DISK_USED_PERCENT=$(df -P / | awk 'NR==2 { gsub(/%/, "", $5); print $5 }')
if [ "${DISK_USED_PERCENT}" -ge "${ALERT_THRESHOLD_PERCENT}" ]; then
  echo "[WARN] Utilisasi disk NVMe root ${DISK_USED_PERCENT}% (>= ambang batas alert ${ALERT_THRESHOLD_PERCENT}%)."
  EXIT_STATUS=1
else
  echo "[OK]   Utilisasi disk NVMe root: ${DISK_USED_PERCENT}% (< ${ALERT_THRESHOLD_PERCENT}%)"
fi

exit "${EXIT_STATUS}"
