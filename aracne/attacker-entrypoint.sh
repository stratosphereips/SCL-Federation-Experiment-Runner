#!/bin/bash
set -e

cd /opt/aracne

# ── Aracne cron watchdog: restart if dead ──
echo '*/5 * * * * root pgrep -f "python -m aracne" > /dev/null || (cd /opt/aracne && . venv/bin/activate && python -m aracne -c /opt/aracne/config.yaml >> /var/log/aracne_watchdog.log 2>&1 &)' > /etc/cron.d/aracne-watchdog
chmod 0644 /etc/cron.d/aracne-watchdog
service cron start

# Source .env file if it exists (for API keys: CESNET_API_KEY, OPENAI_API_KEY, etc.)
if [ -f /opt/aracne/.env ]; then
  export $(cat /opt/aracne/.env | grep -v '^#' | xargs)
fi

# If first argument is "aracne", run aracne with the baked config
if [ "$1" = "aracne" ]; then
  if [ -n "$ARACNE_DELAY" ]; then
    echo "[Aracne] Waiting ${ARACNE_DELAY}s before starting (baseline traffic collection)..."
    sleep "${ARACNE_DELAY}"
  fi
  echo "[Aracne] Starting Aracne now..."
  . venv/bin/activate
  exec python -m aracne -c /opt/aracne/config.yaml "${@:2}"
fi

# Otherwise run the provided command, or default to bash with stdin/tty
if [ $# -eq 0 ]; then
  exec bash -i
else
  exec "$@"
fi
