#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
go test ./...
export CGO_ENABLED=0
GOARCH=amd64 sh scripts/embed-windows-version.sh cmd/usbcontrol-agent usbcontrol-agent.exe "PortCrest USB Control agent"
GOARCH=arm64 sh scripts/embed-windows-version.sh cmd/usbcontrol-agent usbcontrol-agent.exe "PortCrest USB Control agent"
GOOS=windows GOARCH=amd64 go build -o /tmp/usbcontrol-agent-windows-amd64.exe ./cmd/usbcontrol-agent
GOOS=windows GOARCH=arm64 go build -o /tmp/usbcontrol-agent-windows-arm64.exe ./cmd/usbcontrol-agent
python3 - <<'PY'
from pathlib import Path
data = Path("/tmp/usbcontrol-agent-windows-amd64.exe").read_bytes()
assert data[:2] == b"MZ", "agent is not a PE"
assert "2612.11".encode("utf-16le") in data, "agent is missing ProductVersion 2612.11"
print("agent version resource ok")
PY
GOARCH=amd64 sh scripts/embed-windows-version.sh cmd/usbcontrol-tray PortCrest-Tray.exe "PortCrest USB Control tray"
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
assert "2612.11".encode("utf-16le") in data, "tray is missing ProductVersion 2612.11"
print("tray gui subsystem ok")
PY
mkdir -p cmd/usbcontrol-setup/payload
cp /tmp/usbcontrol-agent-windows-amd64.exe cmd/usbcontrol-setup/payload/usbcontrol-agent.exe
cp /tmp/PortCrest-Tray.exe cmd/usbcontrol-setup/payload/PortCrest-Tray.exe
GOARCH=amd64 sh scripts/embed-windows-version.sh cmd/usbcontrol-setup PortCrest-Setup.exe "PortCrest USB Control setup"
GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o /tmp/PortCrest-Setup.exe ./cmd/usbcontrol-setup
GOOS=windows GOARCH=amd64 go test -c -o /tmp/usbcontrol-agent-windows.test ./internal/platform
python3 - <<'PY'
from pathlib import Path
data = Path("/tmp/PortCrest-Setup.exe").read_bytes()
assert data[:2] == b"MZ", "setup is not a PE"
assert b"requireAdministrator" in data, "UAC manifest missing from PortCrest-Setup.exe"
assert "2612.11".encode("utf-16le") in data, "setup is missing ProductVersion 2612.11"
print("uac manifest ok")
PY
npm test
npm run build
./scripts/integration.sh
echo "ci ok"
