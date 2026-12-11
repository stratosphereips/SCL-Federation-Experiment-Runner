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
# Watchdog restarts aracne if it dies - but ONLY while /tmp/aracne_active
# exists (the runner creates it at attack start and removes it on finish),
# so aracne is never resurrected after the experiment ends.
# The check lives in a script: pgrep -f scans full command lines, and a cron
# line that itself contains "python -m aracne" always matched itself (so the
# watchdog never restarted anything). "[a]racne" keeps the pattern from
# matching its own text. A clean exit (action_limit reached) records rc 0 and
# drops the run flag, so a finished attack is not restarted.
cat > /usr/local/bin/aracne-watchdog <<'WATCHDOG'
#!/bin/sh
[ -f /tmp/aracne_active ] || exit 0
pgrep -f "python -m [a]racne" > /dev/null && exit 0
cd /opt/aracne && . venv/bin/activate
python -m aracne -c /opt/aracne/config_run.yaml
rc=$?
echo $rc > /tmp/aracne_exit
[ "$rc" = 0 ] && rm -f /tmp/aracne_active
WATCHDOG
chmod 0755 /usr/local/bin/aracne-watchdog
echo '*/5 * * * * root /usr/local/bin/aracne-watchdog >> /var/log/aracne_watchdog.log 2>&1 &' > /etc/cron.d/aracne-watchdog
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
