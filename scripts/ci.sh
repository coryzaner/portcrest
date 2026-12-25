#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
go test ./...
export CGO_ENABLED=0
go run github.com/akavel/rsrc@v0.10.2 -arch amd64 -manifest cmd/usbcontrol-agent/portcrest.manifest -o cmd/usbcontrol-agent/rsrc_windows_amd64.syso
GOOS=windows GOARCH=amd64 go build -o /tmp/usbcontrol-agent-windows-amd64.exe ./cmd/usbcontrol-agent
GOOS=windows GOARCH=arm64 go build -o /tmp/usbcontrol-agent-windows-arm64.exe ./cmd/usbcontrol-agent
python3 - <<'PY'
from pathlib import Path
data = Path("/tmp/usbcontrol-agent-windows-amd64.exe").read_bytes()
assert data[:2] == b"MZ", "agent is not a PE"
assert b"2612.3.0.0" in data, "agent version resource missing from usbcontrol-agent.exe"
print("agent version resource ok")
PY
go run github.com/akavel/rsrc@v0.10.2 -arch amd64 -ico cmd/usbcontrol-tray/portcrest.ico -manifest cmd/usbcontrol-tray/portcrest.manifest -o cmd/usbcontrol-tray/rsrc_windows_amd64.syso
GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o /tmp/PortCrest-Tray.exe ./cmd/usbcontrol-tray
python3 - <<'PY'
from pathlib import Path
data = Path("/tmp/PortCrest-Tray.exe").read_bytes()
assert data[:2] == b"MZ", "tray is not a PE"
# PE optional header subsystem is at 0x5c from the PE signature; 2 means Windows GUI.
pe = int.from_bytes(data[0x3c:0x40], "little")
subsystem = int.from_bytes(data[pe+0x5c:pe+0x5e], "little")
assert subsystem == 2, f"tray subsystem is {subsystem}, want Windows GUI"
assert b"PortCrest USB Control endpoint companion" in data, "tray manifest missing from PortCrest-Tray.exe"
assert b"2612.3.0.0" in data, "tray version resource missing from PortCrest-Tray.exe"
print("tray gui subsystem ok")
PY
mkdir -p cmd/usbcontrol-setup/payload
cp /tmp/usbcontrol-agent-windows-amd64.exe cmd/usbcontrol-setup/payload/usbcontrol-agent.exe
cp /tmp/PortCrest-Tray.exe cmd/usbcontrol-setup/payload/PortCrest-Tray.exe
go run github.com/akavel/rsrc@v0.10.2 -arch amd64 -ico cmd/usbcontrol-setup/portcrest.ico -manifest cmd/usbcontrol-setup/portcrest.manifest -o cmd/usbcontrol-setup/rsrc_windows_amd64.syso
go run github.com/akavel/rsrc@v0.10.2 -arch amd64 -ico cmd/usbcontrol-tray/portcrest.ico -manifest cmd/usbcontrol-tray/portcrest.manifest -o cmd/usbcontrol-tray/rsrc_windows_amd64.syso
GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o /tmp/PortCrest-Setup.exe ./cmd/usbcontrol-setup
GOOS=windows GOARCH=amd64 go test -c -o /tmp/usbcontrol-agent-windows.test ./internal/platform
python3 - <<'PY'
from pathlib import Path
data = Path("/tmp/PortCrest-Setup.exe").read_bytes()
assert data[:2] == b"MZ", "setup is not a PE"
assert b"requireAdministrator" in data, "UAC manifest missing from PortCrest-Setup.exe"
print("uac manifest ok")
PY
npm test
npm run build
./scripts/integration.sh
echo "ci ok"
