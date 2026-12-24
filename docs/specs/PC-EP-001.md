# PC-EP-001 — PortCrest 0.1.1 Truthful Evidence & Security Hardening

Merged specification for PortCrest USB Control release **0.1.1**. This document combines the product hardening spec (`PC-EP-001`) and the live-console spec into one P0/P1 release.

Branding stays **PortCrest / USB Control**. Live USB enforcement stays off (`DryRun` remains true).

Status values:

- **implemented** — already true on the stacked base (PR #4 / PR #6) and left intact
- **fixed-in-this-PR** — required for 0.1.1 and delivered here
- **deferred-to-0.2+** — recorded, not in this release

## Non-regression (must keep)

| ID | Requirement | Status |
| --- | --- | --- |
| KEEP-1 | Purview Graph sensitivity-label sync, GUID-then-name matching, DLP picker | implemented |
| KEEP-2 | Signed-in user badge and sign-out | implemented |
| KEEP-3 | ClamAV online sync with ClamAV User-Agent and freshclam fallback | implemented |
| KEEP-4 | Windows tray GUI, reconnect loop, HKLM Run + logon task | implemented |
| KEEP-5 | Four-step Policy wizard | implemented |
| KEEP-6 | Quick Allow/Block on devices, endpoints, and policies | implemented |
| KEEP-7 | Dry-run default; do not enable live USB enforcement | implemented |

## 1. Truthful evidence and state (P0)

| ID | Requirement | Status |
| --- | --- | --- |
| P0-1 / PC-C03 / P1-9 | Write `directory.synced` only when a real connector is configured and actually ran. Include connector, result, counts, and duration. Unconfigured orgs produce **0** `directory.synced` events over 24 hours. Routine healthy syncs stay out of the noisy audit stream (failures/changes + daily summary). Do not delete or rewrite existing audit rows. Append a correction event for prior unconfigured sync rows without breaking hash verification. | fixed-in-this-PR |
| P0-2 / PC-C03 / PC-F03 | Dashboard checklist, Onboarding, and Directory read one computed connector status: `not_configured`, `connected`, `failing`, `sample`. “Connect Entra or Active Directory” is done only after a real sync returns verified records. Empty successful sync ≠ not configured ≠ sample. | fixed-in-this-PR |
| P0-3 / PC-B01 / PC-B02 / P1-12 | One computed endpoint state, first-match: `never_synced`, `offline`, `error`, `stale`, `sync_pending`, `synced`. Never claim “Offline — Using Cached Policy” without a confirmed policy hash. Separate assigned vs applied policy. Summary tiles add up to enrolled endpoints. Reject acknowledgements whose hash does not match the signed policy. | fixed-in-this-PR |
| P0-4 / P2-4 | Shared inclusive date-range parser. `to` includes the full end day (`23:59:59.999`). Investigations, Reports, and exports return identical counts. Invalid or reversed ranges fail with a clear message. Distinguish “No matches” from “The log is empty”. | fixed-in-this-PR |
| P0-5 | Usage Insights: separate “no unused permissions” from “not enough data to judge”. Zero USB storage usage or no groups shows an honest empty/insufficient-data state. | fixed-in-this-PR |
| P0-6 | Policy editor never shows the saved confirmation on initial load. Show it only after a successful save. Show unsaved-changes and real save errors while preserving edits. | fixed-in-this-PR |

## 2. Security and auth hardening (P0/P1)

| ID | Requirement | Status |
| --- | --- | --- |
| PC-C01 / P1-6 | Deny-by-default tenant scoping. An explicit org ID the user is not a member of returns 403/404. Never silently fall back to the first membership. Membership + role checks on every request, download, and export. Cross-tenant isolation tests. | fixed-in-this-PR |
| PC-C02 / P1-5 | Production auth fails closed when unset (no `demo` / `admin` fallback). No-app-role OIDC sign-in defaults to minimal `requester`, not `manager`. When Cloudflare Access auth is enabled, verify JWT signature/JWKS, audience, and expiry inside the app. | fixed-in-this-PR |
| PC-D05 | Access review auto-revoke defaults **OFF** until an admin enables it. | fixed-in-this-PR |
| P1-1 / PC-A02 / P2-10 | Tokenized installer download is a CSRF-protected POST. Audit who created the token. Admins can list and revoke unused tokens. Exact token lifetime is shown beside each button (console token 7 days vs download token 24 hours). | fixed-in-this-PR |
| P1-3 | Nonce-based `Content-Security-Policy-Report-Only` (`default-src 'self'`, nonce `script-src`, …). Remove `X-Powered-By`. | fixed-in-this-PR |
| PC-G01 / PC-G02 | GET handlers do not mutate state (no `expireGrants` on read). Worker maintenance uses DB-backed advisory/lease locks so replicas do not duplicate expiry/sync/SIEM work. | fixed-in-this-PR |

## 3. Operator workflow and accessibility (P0/P1/P2)

| ID | Requirement | Status |
| --- | --- | --- |
| PC-B03 / PC-D01 / P1-13 / P1-14 | Temporary USB grant form moves to one slide-over. Defaults: Read-Only, 30 minutes, required reason. Timed storage grants only for removable storage. Peripherals get Allow/Block. Disable targeted storage grants when stable identity is missing. VID/PID-only storage cannot create a broad implicit allow. | fixed-in-this-PR |
| P1-10 / P1-11 / P2-9 | Investigations newest-first. Server-side search/filter. Plain-name multi-select instead of typed event codes. Admin/system events use Success/Failure badges. Allow/Block reserved for USB access events. | fixed-in-this-PR |
| P2-1 | Accessible `aria-label` / `<label>` on all DLP controls, with an automated test. | fixed-in-this-PR |
| P2-2 | Distinct per-page `<title>`: `Page · Organization · PortCrest`. | fixed-in-this-PR |
| P2-3 | Fix React hydration `#418` timestamp mismatch. Deterministic timestamps with zone and UTC tooltip. | fixed-in-this-PR |
| P2-6 / P2-7 / P2-8 | Merge Policy Sync into Endpoints and Usage Insights into Usage. Old routes redirect. “New organization” moves into the org switcher with confirmation. Ctrl+K ranks exact/prefix matches first. | fixed-in-this-PR |

## Deferred to 0.2+

| ID | Requirement | Status |
| --- | --- | --- |
| DEF-1 | Live USB enforcement / turning `DryRun` off in production | deferred-to-0.2+ |
| DEF-2 | MIP SDK decryption of Purview-encrypted bodies | deferred-to-0.2+ |
| DEF-3 | Authenticode-signed production installer distribution | deferred-to-0.2+ |
| DEF-4 | macOS endpoint agent | deferred-to-0.2+ |
| DEF-5 | Windows minifilter | deferred-to-0.2+ |
| DEF-6 | Full CSP enforcement (this release ships Report-Only) | deferred-to-0.2+ |
| DEF-7 | Multi-region worker coordination beyond DB lease/advisory lock | deferred-to-0.2+ |

## Traceability map (implementation)

| Requirement | Primary code |
| --- | --- |
| P0-1 | `src/service.ts` `sync` / `maintain`, `src/directory-status.ts` |
| P0-2 | `src/directory-status.ts`, dashboard / onboarding / directory pages |
| P0-3 | `src/endpoint-state.ts`, `src/sync.ts`, `src/service.ts` `endpoints` / `heartbeat` |
| P0-4 | `src/date-range.ts`, investigations, reports, usage, evidence pack |
| P0-5 | `src/wave2.ts` `insights`, insights board |
| P0-6 | `components/PolicyEditor.tsx` |
| PC-C01 | `src/http.ts` `organizationFor` |
| PC-C02 | `src/auth.ts`, `src/oidc.ts`, `src/cf-access.ts` |
| PC-D05 | `app/review/page.tsx`, `src/service.ts` `startReview` |
| P1-1 | `src/http.ts` setup download + tokens, `components/TokenCreator.tsx` |
| P1-3 | `proxy.ts`, `next.config.ts` |
| PC-G01 | `src/service.ts` read paths |
| PC-G02 | `src/worker.ts`, store lease |
| PC-B03 | `app/devices/page.tsx`, grant slide-over |
| P1-10 | `src/investigations.ts`, investigations page |
| P2-1 | `components/ops/dlp-board.tsx` |
| P2-2 | page `generateMetadata` |
| P2-3 | `app/lib/text.ts` |
| P2-6 | nav, `/sync` and `/insights` redirects |

## Acceptance checks

- `go test ./...`
- `npm test`
- `npm run build`
- `./scripts/integration.sh`
- `GOOS=windows GOARCH=amd64` cross-compile
