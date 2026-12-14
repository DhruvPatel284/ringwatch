#!/usr/bin/env bash
set -euo pipefail

# Reproducible benchmark & pprof capture script for ringwatch.
# Usage:
#   ./scripts/bench_syscalls.sh
#   PPROF_URL=http://127.0.0.1:6060 CONTAINER_NAME=ringwatch-victim ./scripts/bench_syscalls.sh

OUT_DIR="${OUT_DIR:-./bench-results/$(date -u +%Y%m%dT%H%M%SZ)}"
BENCH_TIME="${BENCH_TIME:-2s}"
BENCH_COUNT="${BENCH_COUNT:-3}"
PPROF_URL="${PPROF_URL:-}"
PPROF_SECONDS="${PPROF_SECONDS:-10}"
CONTAINER_NAME="${CONTAINER_NAME:-}"
SYSCALL_ITERS="${SYSCALL_ITERS:-500}"

mkdir -p "${OUT_DIR}"

record_env() {
  local meta_file="${OUT_DIR}/env.txt"
  {
    echo "timestamp_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "uname=$(uname -a 2>/dev/null || true)"
    echo "go_version=$(go version 2>/dev/null || true)"
    echo "git_commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
    if command -v nproc >/dev/null 2>&1; then
      echo "cpu_cores=$(nproc)"
    fi
    if [ -r /proc/cpuinfo ]; then
      echo "cpu_model=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | xargs || true)"
    fi
  } > "${meta_file}"
  echo "[bench] recorded environment metadata to ${meta_file}"
}

run_go_benchmarks() {
  local bench_file="${OUT_DIR}/go-benchmarks.txt"
  echo "[bench] running Go microbenchmarks (benchtime=${BENCH_TIME}, count=${BENCH_COUNT})..."
  go test -run=^$ -bench=. -benchmem -benchtime="${BENCH_TIME}" -count="${BENCH_COUNT}" ./... | tee "${bench_file}"
}

drive_container_syscalls() {
  if [ -z "${CONTAINER_NAME}" ]; then
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "[bench] docker CLI not found; skipping container syscall load" >&2
    return 0
  fi

  echo "[bench] driving ${SYSCALL_ITERS} exec/openat/connect bursts in container ${CONTAINER_NAME}..."
  docker exec "${CONTAINER_NAME}" sh -c "
    i=0
    while [ \$i -lt ${SYSCALL_ITERS} ]; do
      /bin/true >/dev/null 2>&1
      cat /etc/hostname >/dev/null 2>&1 || true
      i=\$((i + 1))
    done
  "
}

capture_pprof() {
  if [ -z "${PPROF_URL}" ]; then
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "[bench] curl not found; skipping pprof capture" >&2
    return 0
  fi

  echo "[bench] capturing pprof profiles from ${PPROF_URL}..."
  curl -fsS "${PPROF_URL}/debug/pprof/heap" > "${OUT_DIR}/heap.pb.gz"
  curl -fsS "${PPROF_URL}/debug/pprof/allocs" > "${OUT_DIR}/allocs.pb.gz"
  curl -fsS "${PPROF_URL}/debug/pprof/goroutine" > "${OUT_DIR}/goroutine.pb.gz"
  curl -fsS "${PPROF_URL}/debug/pprof/profile?seconds=${PPROF_SECONDS}" > "${OUT_DIR}/cpu.pb.gz"
  echo "[bench] saved pprof profiles to ${OUT_DIR}/"
}

record_env
run_go_benchmarks
drive_container_syscalls
capture_pprof

echo "[bench] complete: results saved in ${OUT_DIR}"
