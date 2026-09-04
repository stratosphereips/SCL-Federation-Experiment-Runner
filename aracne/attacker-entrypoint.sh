#!/bin/bash
set -e

# ── Lab-hygiene firewall (requires NET_ADMIN cap on the container) ──
# Allow traffic to/from the local docker networks, allow the internet, and
# explicitly drop anything to/from 147.32.0.0/16 (CTU). Policy stays accept;
# these are accept-before-drop rules for exactly the stated semantics.
if command -v nft >/dev/null 2>&1; then
  nft add table inet aracne_fw 2>/dev/null || true
  nft add chain inet aracne_fw input '{ type filter hook input priority 0; policy accept; }' 2>/dev/null || true
  nft add chain inet aracne_fw output '{ type filter hook output priority 0; policy accept; }' 2>/dev/null || true
  nft add rule inet aracne_fw input ip saddr '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }' accept 2>/dev/null || true
  nft add rule inet aracne_fw output ip daddr '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }' accept 2>/dev/null || true
  nft add rule inet aracne_fw input ip saddr 147.32.0.0/16 drop 2>/dev/null || true
  nft add rule inet aracne_fw output ip daddr 147.32.0.0/16 drop 2>/dev/null || true
fi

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
