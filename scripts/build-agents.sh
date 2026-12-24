#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin
export CGO_ENABLED=0
GOOS=linux GOARCH=amd64 go build -o bin/usbcontrol-agent-linux-amd64 ./cmd/usbcontrol-agent
GOOS=windows GOARCH=amd64 go build -o bin/usbcontrol-agent-windows-amd64.exe ./cmd/usbcontrol-agent
GOOS=windows GOARCH=arm64 go build -o bin/usbcontrol-agent-windows-arm64.exe ./cmd/usbcontrol-agent
echo "agents are in bin/"
