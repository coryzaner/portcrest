# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

PortCrest 0.1.x is a pilot release. Windows USB enforcement stays in dry-run unless an operator explicitly enables it.

## Reporting a vulnerability

Report suspected vulnerabilities privately through **GitHub Private Vulnerability Reporting**. Do not open a public issue for a security problem.

On the repository, open **Security → Report a vulnerability** and include:

- A short description of the issue and the affected component (console, gateway, Windows agent, Linux agent, or tray)
- Steps to reproduce, or a proof of concept that stays within a lab you own
- The version or commit you tested
- Any suggested fix, if you have one

If Private Vulnerability Reporting is not yet enabled on a private review copy, contact the repository owner through GitHub rather than filing a public issue.

You should receive an acknowledgement within five business days. We will keep you updated while we confirm the report, prepare a fix, and coordinate disclosure. Please give us a reasonable window to ship a patch before any public write-up.

Do not test against systems you do not own or administer. Do not access, modify, or exfiltrate data that is not yours.

## Threat model highlights

- **mTLS agent transport.** Enrollment uses server-authenticated TLS. Later agent calls require a client certificate issued by the console CA. A bearer token is accepted only on a connection that presented that certificate. The console HTTP route does not accept enroll or agent calls.
- **Fail-closed production auth.** When `USBC_STAGE=production` and authentication is unset, the console refuses to open. Demo sign-in is a local development mode, not a production fallback.
- **Least privilege for directory users.** An Entra user with no app role is signed in as `requester`. That role can view its own USB access requests and cannot open operator pages, APIs, or exports.
- **Fail-closed Cloudflare Access roles.** When `USBC_AUTH=cloudflare`, only emails listed in `USBC_CF_ADMIN_EMAILS` or `USBC_CF_OPERATOR_EMAILS` receive operator roles. Every other verified Access user is a `requester`.
- **Tenant isolation.** Organization membership is checked on every console request, download, and export. An explicit foreign organization id is rejected.
- **Non-enforcing default.** New Windows installs stay in dry-run (`DryRun`). Live device disable is an explicit operator choice (`--enforce` / `USBC_LIVE_USB`), not the shipping default.
- **Secrets stay out of source.** Client secrets, session secrets, bind passwords, and the agent CA private key are environment or filesystem secrets. They are not stored in this repository.

## Out of scope for this release

Live USB enforcement, Authenticode production signing, a Windows minifilter, macOS agents, and CSP enforcement (this release ships Report-Only) are deferred. See `docs/specs/PC-EP-001.md`.
