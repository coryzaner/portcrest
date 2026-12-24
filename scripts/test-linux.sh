#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
go test ./...
./scripts/integration.sh
echo "linux checks ok"
