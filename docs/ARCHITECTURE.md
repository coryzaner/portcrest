# Architecture

USB Control is a small control plane and a per-computer agent. The product name and `YYMM.N` version live in `config/product.json` (agents can override them with `-X` link flags). This repository is original code. Public product descriptions were used as a feature checklist, not as a source of code, layout, or branding.

## What this version does

- Tenants (organizations), computers, USB inventory, and policies.
- USB allow and block by vendor id, product id, serial, and device class. More specific rules win. Equal specificity prefers block, then the earlier rule.
- Removable storage can be blocked, made read-only, or limited to encrypted media. The agent does not format drives.
- Programs can be stopped from running off removable media.
- Other exits are policy: printers, Wi-Fi, Bluetooth, cameras, phones (MTP), and new keyboards. A keyboard that is already attached when the agent starts is left alone. Hubs are never deauthorized.
- Tamper-evident audit log. Each row includes the SHA-256 of the previous row. CSV and PDF export. The chain detects edits; a person who can rewrite the database can still rewrite the whole chain.
- Patch inventory and deployment. Agents report installed applications, pending Windows updates, and winget upgrades. Administrators can queue scans, OS or third-party patches, and hash-pinned MSI/EXE/MSIX packages. The default package store is local or NFS-mounted `PATCH_STORAGE_DIR` (`/var/lib/usb-control/patches`). Endpoints download cached packages with short-lived HMAC URLs, SHA-256 checks, and HTTP Range support. Optional Cloudflare R2 remains available. When `PATCH_UPSTREAM_PROXY_URL` is set, vendor installer fetches leave through that single HTTPS proxy. The Package Library on Patch Management caches curated official Windows installers into the same store. Allowlist hosts are listed in [docs/PATCH-CATALOG.md](PATCH-CATALOG.md).
- Just-in-time access. A person at the computer asks for a blocked device, with a reason and a duration. An admin approves or denies. Access expires on its own. An offline code covers a computer that cannot reach the console. The code is not written into the audit log.
- Microsoft Entra groups, on-prem Active Directory groups, and Intune enrollment can decide which policy applies. Demo mode uses a built-in directory and does not call Microsoft or a domain controller.
- Windows and Linux agents share one policy engine. macOS is not a supported endpoint.

## Stack

The console is a Next.js application. That is the process a hosted Node environment can run, and it is also the API the agents call. Domain rules (policy, hash chain, unlock codes, directory mode) are plain TypeScript modules tested with `node:test`.

The agent is Go. One module cross-compiles with `CGO_ENABLED=0`. Linux enforcement uses sysfs and udev text. Windows enforcement uses the documented device-installation policy registry plus SetupAPI, and stays in user mode. A Windows agent also reports the domain groups on its token so an on-prem group can match a computer that is not in Entra.

The console keeps a seeded in-memory demo unless a database is configured. Set `DATA_DIR` for SQLite (`node:sqlite`). Set `DATABASE_URL`, or `PGHOST`, `PGUSER`, `PGPASSWORD`, and `PGDATABASE`, for PostgreSQL. Preview stage never opens either database. The container and the Azure deployment use PostgreSQL. Endpoint agents are native binaries and are not part of the container.

## Enrollment

Enrollment and later calls are split on purpose. A new computer has no certificate yet.

1. An admin creates a one-time token. The server stores only its SHA-256.
2. The agent generates an ECDSA P-256 key and a certificate request.
3. It posts the request to the enroll port with the token. That port is server-authenticated TLS. The agent pins the CA passed with `--ca`, or uses the system roots only when `--system-roots` is set. It never skips verification.
4. The server signs the request with a CA it creates on first start under the TLS directory. The private CA key is not in the repository.
5. Later calls use the client certificate on the agent gateway. A bearer token is accepted only on a connection that presented that certificate. The token expires and can be revoked. The console's public HTTP route does not accept enroll or agent calls.
6. On enrollment the agent also generates an Ed25519 device key, stores the private key with mode `0600`, and registers the public key. Over HTTPS `:443` the agent signs each request. The server checks the pinned key, a five-minute timestamp window, and a nonce replay cache. Revoked computers are refused. Ports `:8443` and `:8444` remain strict mTLS and reject a device-key header that arrives without a client certificate.

The unlock key for offline codes is random, stored on the computer record, and returned once at enrollment.

## Policy on the computer

The server resolves scope before the agent sees a policy. Policies are ordered by priority, lowest number first. The first scope that matches wins. Scope is all computers, selected Entra or Active Directory groups, Intune-enrolled, Intune-compliant, or not in Intune. A computer whose Intune state is still unknown matches only “all computers”.

The agent caches that policy and any active grants in an HMAC-signed file. The key is separate from `state.json`. If the console is unreachable it keeps enforcing that cache. A bad signature or an unknown person blocks USB storage.

## USB storage

Storage is decided for the signed-in person. Precedence, in the console and in the agent, is explicit deny, then an exception that allows access, then a group rule, then the default. A locked console or no signed-in person is blocked. When more than one session is unlocked, the stricter result wins.

The agent reports the console session from Windows Terminal Services (`WTSEnumerateSessions` / `WTSQuerySessionInformation`, including Azure AD `AzureAD\user` and Microsoft accounts) and, if that API is unavailable, `query user`. Linux uses `loginctl`. Windows also reads the logon SID and UPN from the session token, including an Entra cloud SID. Tray access requests identify the caller from the named-pipe client token, never from a subject string sent by the UI. Linux reads `sssctl user-show` and, when that is missing, `USBC_IDENTITY_MAP` or `/etc/usb-control/identity.map` (`logon upn [sid]`). The server rewrites that hint to one directory person (SID, object id, or exact email, otherwise one local-part or sAMAccountName) and resolves groups from the directory. A logon that matches nobody, or two people, stays unresolved and storage is blocked. Group ids sent by the agent are not used. Each exception has an owner, a reason, and an optional end date. The console suggests 90 days. A drive exception can be limited to people or groups, which is how a company-issued encrypted drive is approved. Scan-before-access still applies unless an administrator marks that drive scan exempt. That choice is an audit event.

Windows device-installation policy is machine-wide. The class deny stays in place. A present drive is instance-allowed only after every volume on it scans clean. Until then the volume is read-only and non-executable, and a failed or missing scan leaves the class deny with no instance allow. A Windows minifilter is not in this version. Usage records the access mode and the volume size, not a file list. SD cards, Thunderbolt, and NVMe are not USB class denies. Disabling a keyboard from user mode is not a BadUSB control.

`USBC_LIVE_USB` unset disables storage and volumes that are already installed. `0` writes policy and does not disable a live device. `1` also disables other blocked classes except hubs. Windows Home does not enforce the registry policy.

## Audit chain

The hash covers, in order, separated by newlines: previous hash, sequence, recorded time, observed time, tenant, computer, type, decision, rule id, detail, actor, vendor, product, serial, class, device name, grant id. The sequence starts at 1 for each tenant. The client event id is stored for de-duplication and is not part of the hash. CSV cells that start with `=`, `+`, `-`, or `@` are prefixed so a spreadsheet does not treat them as formulas.

## Microsoft Graph and Active Directory

Live Graph calls happen only when the stage is production, the client id, secret, and tenant id are set in the environment, and the organization's directory id is not one of the sample ids. The token is a client-credentials token for that customer's directory. It is not logged. Paging stops after five pages. The exact permissions are in `docs/ENTRA.md`.

On-prem groups use LDAPS. The address, bind DN, and bind password come from `AD_LDAPS_URL`, `AD_BIND_DN`, and `AD_BIND_PASSWORD`. The base DN is stored on the organization. The bind is read-only. Nested membership uses the Active Directory matching rule `1.2.840.113556.1.4.1941`. TLS verification is on, and the URL must be `ldaps://`. Sample base DNs and preview never open a socket. Each group in the console is labeled Entra or Active Directory.

A computer is managed by Intune when a sync matches it to an Intune device. Otherwise it is managed by the agent that enrolled it. New enrollments start as not in Intune.

## Per-operating-system enforcement

### Linux

The agent reads `/sys/bus/usb/devices` (or `--sysfs` in tests), classifies interfaces, and writes `authorized`. Storage is interface class `08`. Hubs (class `09`) are skipped. A netlink uevent socket wakes the loop; a poll covers the case where netlink is unavailable. Generated udev rules deny class `08` and then apply allow rules, because later udev assignments win. `authorized_default` is not changed unless `--strict-usb-default-deny` is set, because a default of 0 can lock out a USB keyboard. Before a storage interface is authorized, every partition is scanned. A mounted volume is remounted `ro,noexec,nodev,nosuid` for that scan, and an unmounted device stays unauthorized. A partition that appears during the scan is scanned before `authorized` is set to 1. Read-only and noexec after a clean scan are a remount of a path under `/media`, `/mnt`, `/run/media`, or `/Volumes`. Encryption is inferred from a LUKS UUID or a plaintext filesystem type. Unknown encryption becomes read-only when the policy requires encryption. Proven plaintext is blocked. Nothing is formatted.

### Windows

The agent writes the documented device-installation restriction policy under `HKLM\Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions`:

- `DenyDeviceIDs` and `DenyDeviceIDsRetroactive` when the default for USB storage is block.
- Numbered `REG_SZ` values `USB\Class_08` and `USBSTOR\Disk` under the `DenyDeviceIDs` subkey. The value name is the index (`1`), and the data is the hardware id.
- Allow rules become `USB\VID_xxxx&PID_yyyy`, or an instance id when a serial is present, under `AllowDeviceIDs` / `AllowInstanceIDs`.
- `AllowDenyLayered` so an allow instance id can sit above a device-id deny. Within one layer, prevent still beats allow, so a serial (instance id) is what actually exempts a device from `USB\Class_08`.
- The agent replaces the numbered values it owns. On a machine that already uses these lists, that is a clobber. Do not point it at a host whose device-install policy is managed elsewhere.

It does not deny every USB device, USB class `03`, or the DiskDrive class. That would remove keyboards or internal disks.

Removable storage execution uses `Deny_Execute` on `{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}` and the CD-ROM GUID `{53f56308-b6bf-11d0-94f2-00a0c91efb8b}`. Read-only sets `Deny_Write` on the disk GUID. Require-encryption sets `RDVDenyWriteAccess` under `Software\Policies\Microsoft\FVE` (BitLocker denies writes to unprotected removable drives) and does not blanket-deny writes, or an encrypted drive could not be used. MTP block sets deny read, write, and execute on the WPD GUID `{6AC27878-A6FA-4155-BA85-F98F491D4F33}`.

Arrival is a top-level window on the same thread as its message pump, plus a SetupAPI poll. `WM_DEVICECHANGE` and session changes wake the loop. A message-only window is not used, because it does not receive device arrival. Immediate disable uses `SetupDiCallClassInstaller` (`DIF_PROPERTYCHANGE` / `DICS_DISABLE`) and `CM_Disable_DevNode` for storage unless `USBC_LIVE_USB=0`. `USBC_LIVE_USB=1` also disables other blocked classes except hubs and is not a BadUSB control. The registry policy is written whenever the agent runs and is not in `--dry-run`. Wi-Fi and Bluetooth radios are not changed.

On Windows the agent also reads the current token's domain groups (`S-1-5-21-` and their names) and sends them on heartbeat. Linux omits that field, so a Linux heartbeat does not clear groups that a directory sync already stored. The PowerShell command is a fixed script. It does not take a path or a group name from input.

A kernel minifilter would see the write before the filesystem. It is not in this version. It needs a signed driver.

Windows Home can ignore these policy keys. The round-trip test writes under `HKCU\Software\USBControl\AgentTest\...` so it does not edit the machine policy.

## Console

Navigation is Dashboard, Approvals, Policies, AV Scans, DLP, Endpoints, Directory, Connectors, Enrollment, and Reports. Connector setup lives on Connectors. Labels are plain language. Three templates are one click: USB storage blocked, read-only for everyone, and learning mode. Exceptions, reports, usage, and the access review are in [SIEM.md](SIEM.md) and the policy page. A new organization opens on the setup guide. Empty lists say what to do next. Sample organizations are labeled. On a dev server the simulated viewer is labeled too. The hosted app does not use that viewer and does not have a password form of its own; the host signs the viewer in.

State-changing console requests must be same-origin (`Sec-Fetch-Site: same-origin` or `none`). If that header is missing, an `Origin` that is present and not `null` is accepted. The check does not compare `Origin` to `Host`. Agent routes use the bearer token or the client certificate, not a browser cookie.

## What was verified where

Linux sysfs enforcement and enrollment are executed in this environment. The Windows agent is verified by `CGO_ENABLED=0` cross-compilation of the binary and of `go test -c`, plus the pure plan tests that run on Linux. No Windows host and no physical USB device were available here.
