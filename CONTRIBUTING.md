# Contributing to PortCrest

Thanks for helping improve PortCrest. This document covers local setup, tests, and the pull request checklist.

## Prerequisites

- Node.js 22
- Go 1.27.5 (`CGO_ENABLED=0` is the default)
- Docker and Docker Compose, for the local console + PostgreSQL stack
- Git

Optional, depending on the change:

- ClamAV (`clamdscan`) for scan-path work
- A Windows machine for `scripts/test-windows.ps1` and Authenticode experiments

## Local development

```bash
npm ci
npm test
npm run dev
```

Open http://127.0.0.1:3000. Demo mode uses the sample organizations and a simulated viewer. Copy `.env.example` to `.env` only for local overrides. Never commit a filled-in `.env`.

Gateway and agent enrollment:

```bash
npm run gateway
go build -o usbcontrol-agent ./cmd/usbcontrol-agent
```

See the README for the enroll and run commands.

## Tests

Run the same checks CI expects:

```bash
go test ./...
npm test
npm run build
./scripts/integration.sh
GOOS=windows GOARCH=amd64 go build -o /tmp/usbcontrol-agent-windows-amd64.exe ./cmd/usbcontrol-agent
```

`./scripts/ci.sh` runs the Go tests, Windows cross-compile, npm tests, console build, and integration script together.

Linux enforcement against a fake sysfs tree is covered by `scripts/test-linux.sh` and `scripts/integration.sh`. Windows registry round-trips live in `scripts/test-windows.ps1` and do not disable devices unless `USBC_LIVE_USB=1`.

## Coding conventions

- Keep policy, audit, unlock, and directory rules in TypeScript modules that can be tested without the UI.
- Keep the Go agent free of CGO so Windows and Linux binaries cross-compile from one machine.
- Fail closed on auth, tenant membership, scan results, and signature age.
- Do not log tokens, client secrets, unlock codes, or private keys.
- Use placeholder hosts such as `portcrest.example.com` and `192.0.2.10` in docs and tests. Do not add real tenant ids, lab addresses, or personal machine names.
- Match the existing file style. Prefer small, reviewable changes.

## Pull request checklist

- [ ] The change has a clear purpose and stays within that purpose
- [ ] `go test ./...`, `npm test`, and `npm run build` pass
- [ ] `./scripts/integration.sh` passes when the change touches enrollment, the gateway, or the Linux agent
- [ ] Windows agent or tray changes cross-compile with `GOOS=windows GOARCH=amd64`
- [ ] New behavior has unit or HTTP tests
- [ ] Docs and `.env.example` are updated when configuration changes
- [ ] No secrets, private keys, real tenant ids, or private lab addresses are added
- [ ] USB enforcement stays in dry-run unless the change is explicitly about enforcement

By contributing, you agree that your contributions are licensed under the Apache License, Version 2.0.
