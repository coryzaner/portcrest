#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p public/downloads cmd/usbcontrol-setup/payload
# Generate Explorer/window icon and common-controls manifest with pinned tooling.
go run github.com/akavel/rsrc@v0.10.2 -arch amd64 \
  -ico cmd/usbcontrol-setup/portcrest.ico \
  -manifest cmd/usbcontrol-setup/portcrest.manifest \
  -o cmd/usbcontrol-setup/rsrc_windows_amd64.syso
go run github.com/akavel/rsrc@v0.10.2 -arch amd64 \
  -ico cmd/usbcontrol-tray/portcrest.ico \
  -manifest cmd/usbcontrol-tray/portcrest.manifest \
  -o cmd/usbcontrol-tray/rsrc_windows_amd64.syso
go run github.com/akavel/rsrc@v0.10.2 -arch amd64 \
  -manifest cmd/usbcontrol-agent/portcrest.manifest \
  -o cmd/usbcontrol-agent/rsrc_windows_amd64.syso

gateway=${USBC_GATEWAY_HOST:-}
case "$gateway" in *[!A-Za-z0-9.-]*) echo "USBC_GATEWAY_HOST must be a certificate-matching hostname or IPv4 address" >&2; exit 1;; esac
ca_file=${PORTCREST_CA_FILE:-}
if [ -z "$ca_file" ] && [ -n "${USBC_TLS_DIR:-}" ] && [ -f "$USBC_TLS_DIR/ca.crt" ]; then ca_file="$USBC_TLS_DIR/ca.crt"; fi
if [ -z "$ca_file" ] && [ -n "${DATA_DIR:-}" ] && [ -f "$DATA_DIR/tls/ca.crt" ]; then ca_file="$DATA_DIR/tls/ca.crt"; fi
flags="-H=windowsgui"
if [ -n "$gateway" ]; then flags="$flags -X main.defaultGateway=https://$gateway:8444"; fi
configured=false
if [ -n "$ca_file" ]; then
  [ -n "$gateway" ] || { echo "Provide USBC_GATEWAY_HOST with the public CA" >&2; exit 1; }
  openssl x509 -in "$ca_file" -noout -text | grep -q 'CA:TRUE' || { echo "Expected an actual public CA certificate" >&2; exit 1; }
  # Extract only the public certificate, never a private key or enrollment token.
  public_ca=$(openssl x509 -in "$ca_file" -outform PEM | base64 | tr -d '\r\n')
  flags="$flags -X main.defaultCA=$public_ca"
  configured=true
fi
export CGO_ENABLED=0 GOOS=windows GOARCH=amd64
go mod download
go mod verify
go build -buildvcs=false -trimpath -o public/downloads/usbcontrol-agent.exe ./cmd/usbcontrol-agent
go build -buildvcs=false -trimpath -ldflags="-H=windowsgui" -o public/downloads/PortCrest-Tray.exe ./cmd/usbcontrol-tray
cp public/downloads/usbcontrol-agent.exe cmd/usbcontrol-setup/payload/usbcontrol-agent.exe
cp public/downloads/PortCrest-Tray.exe cmd/usbcontrol-setup/payload/PortCrest-Tray.exe
go build -buildvcs=false -trimpath -ldflags="$flags" -o public/downloads/PortCrest-Setup.exe ./cmd/usbcontrol-setup
printf '{"preconfigured":%s}\n' "$configured" > public/downloads/setup-info.json
(cd public/downloads && sha256sum usbcontrol-agent.exe PortCrest-Setup.exe PortCrest-Tray.exe > SHA256SUMS.txt)
