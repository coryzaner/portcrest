#!/bin/sh
# Starts as root so the TLS directory can be created on a mounted volume, then drops to node.
set -eu
dir="${USBC_TLS_DIR:-/tmp/usb-control-tls}"
secrets="${USBC_SECRETS_DIR:-$dir/secrets}"
mkdir -p "$dir" "$secrets"
if ! chown -R node:node "$dir" "$secrets"; then
  echo "The TLS directory could not be locked down for the node user." >&2
  exit 1
fi
chmod 700 "$dir" "$secrets"
export USBC_TLS_DIR="$dir"
export USBC_SECRETS_DIR="$secrets"
export HOSTNAME=0.0.0.0
export PORT="${PORT:-3000}"
export USBC_BIND="${USBC_BIND:-0.0.0.0}"

ensure_secret() {
  name="$1"
  file="$2"
  eval "current=\${$name:-}"
  if [ -n "$current" ] && [ "${#current}" -ge 16 ]; then
    return
  fi
  if [ -f "$file" ]; then
    current="$(tr -d '\n' < "$file")"
  else
    current="$(openssl rand -base64 32 | tr -d '\n')"
    umask 077
    printf '%s' "$current" > "$file"
    chown node:node "$file"
    chmod 600 "$file"
  fi
  export "$name=$current"
}

ensure_secret USBC_SESSION_SECRET "$secrets/session-secret"
ensure_secret USBC_AUDIT_KEY "$secrets/audit-key"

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
