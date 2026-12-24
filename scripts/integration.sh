#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(mktemp -d)"
trap 'if [[ -n "${GW:-}" ]]; then kill "$GW" 2>/dev/null || true; fi; rm -rf "$root"' EXIT
export USBC_TLS_DIR="$root/tls"
export USBC_HTTP_PORT=8787
export USBC_ENROLL_PORT=8444
export USBC_AGENT_PORT=8443
npx tsx src/gateway.ts >"$root/gateway.log" 2>&1 &
GW=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl -sf "http://127.0.0.1:8787/api/health" >/dev/null; then
    break
  fi
  sleep 0.3
done
curl -sf "http://127.0.0.1:8787/api/health" | grep -q "USB Control"
token="$(curl -sf -H 'Origin: http://127.0.0.1:8787' -H 'content-type: application/json' \
  -d '{"tenantId":"ten_lab","label":"integration"}' \
  http://127.0.0.1:8787/api/v1/tokens | node -e 'let s="";process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const j=JSON.parse(s); if(!j.token) process.exit(1); process.stdout.write(j.token)})')"
CGO_ENABLED=0 go build -o "$root/usbcontrol-agent" ./cmd/usbcontrol-agent
mkdir -p "$root/sysfs/1-1/1-1:1.0" "$root/sysfs/1-0"
printf '1d6b\n' >"$root/sysfs/1-0/idVendor"
printf '0002\n' >"$root/sysfs/1-0/idProduct"
printf '09\n' >"$root/sysfs/1-0/bDeviceClass"
printf '1\n' >"$root/sysfs/1-0/authorized"
printf '0b0d\n' >"$root/sysfs/1-1/idVendor"
printf '5501\n' >"$root/sysfs/1-1/idProduct"
printf 'INT-YARD-77\n' >"$root/sysfs/1-1/serial"
printf '00\n' >"$root/sysfs/1-1/bDeviceClass"
printf '1\n' >"$root/sysfs/1-1/authorized"
printf 'Yard stick\n' >"$root/sysfs/1-1/product"
printf '08\n' >"$root/sysfs/1-1/1-1:1.0/bInterfaceClass"
token_file="$(mktemp)"
chmod 600 "$token_file"
printf '%s' "$token" > "$token_file"
"$root/usbcontrol-agent" enroll --server https://127.0.0.1:8444 --token-file "$token_file" --ca "$USBC_TLS_DIR/ca.crt" --data "$root/agent"
rm -f "$token_file"
"$root/usbcontrol-agent" run --server https://127.0.0.1:8443 --ca "$USBC_TLS_DIR/ca.crt" --data "$root/agent" --sysfs "$root/sysfs" --once --udev-rules "$root/99-usbcontrol.rules"
grep -q '^0$' <(tr -d '\n' <"$root/sysfs/1-1/authorized")
grep -q '^1$' <(tr -d '\n' <"$root/sysfs/1-0/authorized")
curl -sf "http://127.0.0.1:8787/api/v1/evidence.csv?tenant=ten_lab" | grep -q "INT-YARD-77"
echo "integration ok"
