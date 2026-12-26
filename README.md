# PortCrest

Identity-driven removable-media and USB access governance for IT and OT.

PortCrest sits between Microsoft Entra ID, enrolled Windows and Linux computers, and the people who approve temporary device access. Operators write policy once. Agents enforce it on the endpoint. Every allow, block, scan, and approval lands in a hash-chained audit log that can be exported to a SIEM.

This repository is the 2612.10 console, mTLS gateway, Windows agent and tray, and Linux agent. Windows installs stay in **pilot / dry-run** until an operator explicitly enables enforcement. After a computer is enrolled, later agent and tray updates are pulled from the portal over the mTLS gateway.

## Versioning

PortCrest uses Microsoft Intune / Configuration Manager `YYMM.N` versions. `YY` is the two-digit year, `MM` is the month, and `N` is the build in that month. This release is **2612.10** (December 2026, build 7). The console, agent, tray, and setup package show `2612.10`. `package.json` stores the same release as three-part semver `2612.10.0`. Windows file resources use four-part `2612.10.0.0`, with the string `ProductVersion` set to `2612.10`.

## Why PortCrest

USB control fails in two common ways: a blanket block that stops real work, or an allow list that nobody can audit. PortCrest keeps the decision with identity, time, and evidence.

- **Policy wizard** for storage defaults, group scope, scan gates, and just-in-time access
- **JIT time-bound approvals** with manager and security routes, expiry, and offline unlock codes
- **Microsoft Purview** sensitivity-label detection on the endpoint, plus Graph label sync in the console
- **ClamAV** online and offline signature distribution to enrolled agents
- **Six-state endpoint health**: `never_synced`, `offline`, `error`, `stale`, `sync_pending`, `synced`
- **Audit hash chain** with CSV/PDF evidence packs and SIEM export
- **Non-enforcing pilot default** so a first install reports decisions without changing devices
- **Patch management** with software inventory, Windows Update and winget jobs, a curated Package Library of official Windows installers, MSI/EXE/MSIX packages, and optional Cloudflare R2/CDN hosting

## Architecture

```mermaid
flowchart LR
  Entra["Entra ID / Purview Graph Sync"]
  Console["PortCrest Console"]
  Gateway["mTLS Gateway"]
  Agent["Windows Agent"]
  Tray["System Tray"]
  Linux["Linux Agent"]
  ClamAV["ClamAV signature distribution"]
  SIEM["SIEM export"]

  Entra -->|"OIDC sign-in, groups, labels"| Console
  Console -->|"policy, grants, signatures"| Gateway
  Gateway -->|"client certificate required"| Agent
  Gateway -->|"client certificate required"| Linux
  Agent --- Tray
  Console --> ClamAV
  ClamAV --> Gateway
  Console --> SIEM
```

The console is a Next.js app. Domain rules (policy, hash chain, unlock codes, directory mode) are TypeScript modules tested with `node:test`. The gateway terminates enrollment TLS and agent mTLS. Agents are Go binaries built with `CGO_ENABLED=0`.

Enrollment is split on purpose. A new computer posts a CSR with a one-time token on the enroll port. Later calls use the issued client certificate on the agent port. Details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quickstart (Docker Compose)

Local lab stack: PostgreSQL plus the console.

```bash
docker compose up --build
```

Open http://127.0.0.1:3000. The database password in `compose.yaml` is a development default. Override `POSTGRES_PASSWORD` before sharing the stack. Compose also persists `USBC_SESSION_SECRET` and `USBC_AUDIT_KEY` on the `tls-data` volume so the console and gateway share one audit chain. Set those variables yourself before exposing the stack.

Compose caches patch packages in `PATCH_STORAGE_DIR` (default `/var/lib/usb-control/patches`). Bind-mount host or NFS storage with `/var/lib/usb-control/patches:/var/lib/usb-control/patches`. The default Compose stack does not bind host `:80` or `:443`. Start the optional Caddy edge with `docker compose --profile caddy -f compose.yaml -f deploy/caddy.compose.yaml up --build`. Caddy terminates HTTPS on `:443` and routes `/` to the console and `/api/agent/*` plus `/api/v1/agent/*` to the gateway. Set `PORTCREST_HOST` and `PORTCREST_ACME_EMAIL` for a public name. Lab stacks behind `cloudflared` keep `compose.override.yaml`, which publishes the console on loopback and leaves Caddy unpublished. The plain-HTTP gateway bind stays on `127.0.0.1` unless the Caddy profile file opens it on the compose network. Optional split hostnames are documented in `deploy/Caddyfile`. Agents can authenticate on `:443` with a per-computer Ed25519 device key. Ports `:8443` and `:8444` stay strict mTLS and do not accept a device-key header in place of a client certificate.

Without Docker:

```bash
npm ci
npm run dev
```

Demo mode loads the sample organizations. Production auth fails closed when `USBC_STAGE=production` and `USBC_AUTH` is unset.

## Windows agent and tray

Cross-compile from Linux or macOS:

```bash
export CGO_ENABLED=0
GOARCH=amd64 sh scripts/embed-windows-version.sh cmd/usbcontrol-agent usbcontrol-agent.exe "PortCrest USB Control agent"
GOARCH=amd64 sh scripts/embed-windows-version.sh cmd/usbcontrol-tray PortCrest-Tray.exe "PortCrest USB Control tray"
GOOS=windows GOARCH=amd64 go build -o usbcontrol-agent.exe ./cmd/usbcontrol-agent
GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o PortCrest-Tray.exe ./cmd/usbcontrol-tray
```

`scripts/embed-windows-version.sh` writes one `.syso` per package so Explorer shows `ProductVersion` `2612.10`. Tray and setup also embed the icon and application manifest in that same resource.

On Windows, `scripts/ci.sh` is not required; build the same packages, then run `scripts/test-windows.ps1`. Intune packaging is in [docs/INTUNE.md](docs/INTUNE.md).

The tray opens a PortCrest endpoint window with Overview, Activity Log, Request Access, and Offline Unlock tabs. Overview shows hostname, enrollment, dry-run or enforcing mode, active policy name and version, default USB posture, last sync time, which policy applies, temporary access, and recent requests. The setup package enrolls the service and tray and leaves USB enforcement in dry-run. Re-running setup stops the existing service, replaces the installed binaries, and reports the real Windows error if a file is still locked.

### Pilot vs enforcement

| Mode | How you get it | What the agent does |
| --- | --- | --- |
| Pilot / dry-run | Default on Windows; setup writes `DryRun: true` | Reports decisions and inventory. Does not disable devices. |
| Policy only | `USBC_LIVE_USB=0` | Writes device-installation policy. Does not disable a device that is already inserted. |
| Enforcement | `--enforce` and, on Windows, `USBC_LIVE_USB` unset or `1` | Applies the live controls that user mode can enforce. |

Leave new estates in dry-run until policy, identity mapping, and scanning have been reviewed on real hardware. Live enforcement is deferred as a production default; see [docs/specs/PC-EP-001.md](docs/specs/PC-EP-001.md).

### Authenticode

This repository does not Authenticode-sign the Windows agent, tray, or setup package. Production distribution needs a code-signing certificate and a signing step you run outside this tree. An EV certificate from the Hardware Dev Center is required later for a kernel minifilter. Unsigned lab builds will trigger SmartScreen until they are signed.

## Gateway and Linux agent

```bash
npm run gateway
```

| Port | Use |
| --- | --- |
| 8787 | Console API over HTTP, for local use |
| 8444 | Enrollment, server-authenticated TLS |
| 8443 | Agent calls, client certificate required |

```bash
go build -o usbcontrol-agent ./cmd/usbcontrol-agent
./usbcontrol-agent enroll --server https://127.0.0.1:8444 --token-file /path/token --ca /path/ca.crt --data data/agent
./usbcontrol-agent run --server https://127.0.0.1:8443 --ca /path/ca.crt --data data/agent
```

A hosted console uses public HTTPS. The agent then enrolls with `--system-roots`. Linux needs root (or `deploy/usbcontrol-agent.service`) to write sysfs `authorized`.

## Configuration

Copy `.env.example` for local overrides. Do not commit secrets.

| Variable | Purpose |
| --- | --- |
| `USBC_STAGE` | `preview` or `production`. Production refuses to start without a real auth mode. |
| `USBC_AUTH` | `entra`, `cloudflare`, or `platform`. Unset is demo only outside production. |
| `USBC_SESSION_SECRET` | At least 16 characters. Signs the Microsoft session cookie. The console and gateway must share this value, or `USBC_AUDIT_KEY`. |
| `USBC_AUDIT_KEY` | At least 16 characters. Seals the audit hash chain. If unset, the process uses `USBC_SESSION_SECRET`, then a key persisted under `USBC_SECRETS_DIR`. |
| `USBC_PUBLIC_ORIGIN` | Public console origin used for CSRF checks and approval links. Example: `https://portcrest.example.com`. |
| `DATABASE_URL` / `PG*` | PostgreSQL. `DATA_DIR` selects SQLite instead. |
| `USBC_DEMO` | Set `0` to skip sample organizations on an empty database. |
| `ENTRA_CLIENT_ID` | Sign-in application (client) id. Placeholder: `<ENTRA_CLIENT_ID>`. |
| `ENTRA_CLIENT_SECRET` | Sign-in client secret. Never commit this value. |
| `ENTRA_TENANT_ID` | Directory the console accepts. Placeholder: `contoso.onmicrosoft.com` tenant id. |
| `ENTRA_TENANT_ALLOWLIST` | Optional extra directory ids. |
| `ENTRA_REDIRECT_URI` | Exact callback, ending in `/api/v1/auth/entra/callback`. |
| `ENTRA_ALLOW_ALL_TENANT_USERS` | When set, a signed-in directory user is bound to the matching organization. No-app-role users become `requester`. |
| `ENTRA_GRAPH_CLIENT_ID` / `ENTRA_GRAPH_CLIENT_SECRET` | Optional separate Graph app for directory and Purview sync. |
| `AD_LDAPS_URL` / `AD_BIND_DN` / `AD_BIND_PASSWORD` | Read-only LDAPS bind for on-prem groups. |
| `CF_ACCESS_AUD` / `CF_ACCESS_TEAM_DOMAIN` | Cloudflare Access JWT verification when `USBC_AUTH=cloudflare`. |
| `USBC_CF_ADMIN_EMAILS` | Comma-separated Cloudflare Access emails that receive the `admin` role. Unlisted users are not admins. |
| `USBC_CF_OPERATOR_EMAILS` | Comma-separated Cloudflare Access emails that receive the operator (`approver`) role. Admin list wins if an email is on both. |
| `USBC_TLS_DIR` | Agent CA and gateway certificates. Back up the CA key. |
| `USBC_HTTP_PORT` / `USBC_ENROLL_PORT` / `USBC_AGENT_PORT` | Gateway listen ports. Defaults 8787 / 8444 / 8443. |
| `USBC_LIVE_USB` | Windows live disable behavior. See the pilot table above. |
| `USBC_SIEM_WEBHOOK_URL` / `USBC_SIEM_HEC_TOKEN` | Optional SIEM webhook. |
| `USBC_SIEM_SYSLOG_HOST` / `USBC_SIEM_SYSLOG_PORT` | Optional syslog over TLS. |
| `PATCH_STORAGE_BACKEND` | `local` (default) or `r2` for optional Cloudflare R2 package hosting. |
| `PATCH_STORAGE_DIR` | Local or NFS/SAN directory for cached installers. Default `/var/lib/usb-control/patches`. Bind-mount `/var/lib/usb-control/patches:/var/lib/usb-control/patches` in Compose. |
| `PATCH_UPSTREAM_PROXY_URL` / `PATCH_UPSTREAM_PROXY_TOKEN` | Optional single-URL OT egress proxy. Vendor fetches go to `${PATCH_UPSTREAM_PROXY_URL}/fetch?url=...` with a bearer token. Package Library hosts are listed in [docs/PATCH-CATALOG.md](docs/PATCH-CATALOG.md). |
| `PATCH_MAX_PACKAGE_MB` | Maximum installer upload size. Default 512. |
| `R2_ACCOUNT_ID` / `R2_ENDPOINT` / `R2_BUCKET` / `R2_ACCESS_KEY_ID` / `R2_SECRET_ACCESS_KEY` | Cloudflare R2 credentials when the backend is `r2`. |
| `PATCH_CDN_BASE_URL` / `PATCH_CDN_HMAC_KEY` | Optional CDN origin and HMAC key for short-lived package download URLs. |

App roles: `USBControl.Admin`, `USBControl.Approver`, `USBControl.Auditor`, `USBControl.Manager`. A directory user with no app role is a `requester` and can only follow USB requests made for that account. Entra setup is in [docs/ENTRA.md](docs/ENTRA.md).

When `USBC_AUTH=cloudflare`, role assignment is fail-closed: the verified Access email is matched against `USBC_CF_ADMIN_EMAILS` and `USBC_CF_OPERATOR_EMAILS`. Every other Access user is a `requester`.

## Tests

```bash
go test ./...
npm test
npm run build
./scripts/integration.sh
GOOS=windows GOARCH=amd64 go build ./cmd/usbcontrol-agent
```

`scripts/ci.sh` runs the same set, including the Windows tray GUI build.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Entra ID and Graph](docs/ENTRA.md)
- [Intune and Windows install](docs/INTUNE.md)
- [Scanning and ClamAV](docs/SCANNING.md)
- Connectors page: `/connectors` for Microsoft 365 consent, Purview, Active Directory, SIEM, ClamAV, Intune, and Defender status
- [SIEM export](docs/SIEM.md)
- [Azure deployment](docs/AZURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). ClamAV and YARA are separate programs; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
