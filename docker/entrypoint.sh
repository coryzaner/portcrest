#!/bin/sh
# Starts as root so the TLS directory can be created on a mounted volume, then drops to node.
set -eu
dir="${USBC_TLS_DIR:-/tmp/usb-control-tls}"
mkdir -p "$dir"
if ! chown node:node "$dir"; then
  echo "The TLS directory could not be locked down for the node user." >&2
  exit 1
fi
chmod 700 "$dir"
export USBC_TLS_DIR="$dir"
export HOSTNAME=0.0.0.0
export PORT="${PORT:-3000}"
export USBC_BIND="${USBC_BIND:-0.0.0.0}"
cd /app
role="${USBC_ROLE:-all}"
if [ "$role" != "console" ]; then
  su node -s /bin/sh -c 'exec node /app/gateway.mjs' &
  gateway="$!"
  sleep 1
  if ! kill -0 "$gateway" 2>/dev/null; then
    echo "The agent gateway exited during startup." >&2
    exit 1
  fi
fi
if [ "$role" = "gateway" ]; then
  wait "$gateway"
fi
exec su node -s /bin/sh -c 'exec node server.js'
