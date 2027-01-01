#!/bin/sh
set -eu

MIE_DIR="/opt/mie"
MIE_BIN="${MIE_DIR}/mie"
MIE_SERVICE="${MIE_DIR}/mie-service"

# Direct passthrough for local-only commands or explicit foreground service mode.
case "${1:-version}" in
  version|-h|--help)
    exec "${MIE_BIN}" "$@"
    ;;
  service|mie-service)
    shift
    exec "${MIE_SERVICE}" "$@"
    ;;
esac

# One-shot container CLI mode: start an isolated per-invocation mie-service,
# execute `mie "$@"`, shut down the service cleanly, and propagate mie's exit code.
RUN_DIR="$(mktemp -d /tmp/mie-run.XXXXXX)"
ENDPOINT="${RUN_DIR}/mie.sock"
QUARANTINE_DIR="${RUN_DIR}/quarantine"
mkdir -p "${QUARANTINE_DIR}"
chmod 700 "${RUN_DIR}" "${QUARANTINE_DIR}"

"${MIE_SERVICE}" --endpoint "${ENDPOINT}" --data "${MIE_DIR}/data" --quarantine "${QUARANTINE_DIR}" >"${RUN_DIR}/service.log" 2>&1 &
SVC_PID=$!

cleanup() {
  "${MIE_BIN}" --endpoint "${ENDPOINT}" shutdown >/dev/null 2>&1 || true
  if kill -0 "${SVC_PID}" 2>/dev/null; then
    kill -TERM "${SVC_PID}" 2>/dev/null || true
    wait "${SVC_PID}" 2>/dev/null || true
  fi
  rm -rf "${RUN_DIR}"
}
trap cleanup EXIT INT TERM

# Wait up to 30s for mie-service to accept connections on its Unix socket.
READY=0
i=0
while [ "${i}" -lt 300 ]; do
  if ! kill -0 "${SVC_PID}" 2>/dev/null; then
    echo "mie-entrypoint: mie-service exited unexpectedly:" >&2
    cat "${RUN_DIR}/service.log" >&2 || true
    exit 4
  fi
  if "${MIE_BIN}" --endpoint "${ENDPOINT}" ping >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.1
  i=$((i + 1))
done

if [ "${READY}" -ne 1 ]; then
  echo "mie-entrypoint: timed out waiting for mie-service" >&2
  cat "${RUN_DIR}/service.log" >&2 || true
  exit 4
fi

set +e
"${MIE_BIN}" --endpoint "${ENDPOINT}" "$@"
RC=$?
set -e
exit "${RC}"
