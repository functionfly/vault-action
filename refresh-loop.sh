#!/usr/bin/env bash
# Background refresher for the FunctionFly vault action.
#
# Re-fetches the configured secrets every FFLY_REFRESH_INTERVAL seconds
# and re-exports them into $GITHUB_ENV, so a long-running job picks up
# rotated credentials. The runner applies $GITHUB_ENV at the end of each
# step, so a refreshed value lands in the following steps.
#
# The refresher stops when
#   - it is signalled (SIGTERM/SIGINT), or
#   - its PID file is gone or no longer names this process.
# The action documents the cleanup snippet that stops it at the end of a
# job; the runner also tears the job's processes down when the job ends.
#
# All stdio is redirected by the caller, so the step that starts this
# process does not wait on its output pipe.

set -uo pipefail

ACTION_DIR="${FFLY_ACTION_DIR:-${GITHUB_ACTION_PATH:-.}}"
# shellcheck source=./fetch-secrets.sh
source "$ACTION_DIR/fetch-secrets.sh"

pid_file="${FFLY_REFRESH_PID_FILE:-${RUNNER_TEMP:-/tmp}/ffly-vault-refresh.pid}"
interval="${FFLY_REFRESH_INTERVAL:-3600}"

# Refuse to spin on a nonsense interval.
case "$interval" in
  ''|*[!0-9]*) interval=3600 ;;
esac
if [ "$interval" -lt 10 ]; then
  interval=10
fi

# A signal must stop the refresher promptly, even in the middle of a long
# sleep, so the signal is trapped and the sleep is run as a child the
# shell can interrupt.
trap 'exit 0' TERM INT

# refresher_running reports whether this process is still the one the PID
# file names. Removing or replacing the PID file is how a later step
# stops the refresher.
refresher_running() {
  [ "$(cat "$pid_file" 2>/dev/null || true)" = "$$" ]
}

while true; do
  slept=0
  while [ "$slept" -lt "$interval" ]; do
    sleep 5 &
    wait $! || true
    slept=$((slept + 5))
    refresher_running || exit 0
  done

  if ! ffly_fetch_and_export; then
    echo "::warning::vault refresh cycle failed"
  fi
done
