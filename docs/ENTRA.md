# Microsoft Entra ID and Graph

Sign-in is a single-tenant app registration in the directory named by `ENTRA_TENANT_ID`. Optional extra directories go in `ENTRA_TENANT_ALLOWLIST` (comma-separated). The console rejects every other `tid`. Assign the app roles `USBControl.Admin`, `USBControl.Approver`, `USBControl.Auditor`, and `USBControl.Manager`. A signed-in directory user with no app role receives the least-privilege `requester` role: they can view and follow USB access requests made for them, and they cannot open the operator console, exports, or admin APIs. Directory sync uses `ENTRA_GRAPH_CLIENT_ID` and `ENTRA_GRAPH_CLIENT_SECRET` when those are set, and otherwise the sign-in app, and only for a tenant in that allowlist. A user cannot point sync at another directory.

Nothing in the source tree is a client id, secret, or tenant id. The process reads them from the environment. If they are unset, or the stage is preview, or the organization's directory id is one of the sample ids, the console uses the built-in directory and does not call Microsoft.

## Application permissions

These are application permissions, not delegated. The sync job runs without a signed-in user. Admin consent is required. There is no `Directory.Read.All` and there are no write permissions.

| Permission | Why |
| --- | --- |
| `Group.Read.All` | List security groups so a policy can target them. |
| `GroupMember.Read.All` | Read who is in those groups, including devices. |
| `User.Read.All` | Read people (email, object id, on-premises SID) so a console logon can be matched to a deny or a group. |
| `Device.Read.All` | Read directory device objects so enrolled computers can be matched to Entra devices and groups. |
| `DeviceManagementManagedDevices.Read.All` | Read Intune managed devices and compliance state. |
| `IdentityRiskyUser.Read.All` | Read Identity Protection risk. A missing permission leaves risk unknown. |
| `InformationProtectionPolicy.Read.All` | Read tenant Microsoft Purview sensitivity labels so DLP rules can match a label GUID or name. |

Purview label sync calls `GET https://graph.microsoft.com/v1.0/security/informationProtection/sensitivityLabels`. If that application permission is missing, the console keeps any previously stored labels and shows a diagnostic that names `InformationProtectionPolicy.Read.All`. Access tokens are not written to logs.

The token request asks for `https://graph.microsoft.com/.default` against the configured directory:

`https://login.microsoftonline.com/{ENTRA_TENANT_ID}/oauth2/v2.0/token`

The client id and secret are the Graph app's when `ENTRA_GRAPH_CLIENT_ID` is set, and otherwise the sign-in app's. The directory id is the server configuration, not a value a signed-in user can change.

Admin consent:

`https://login.microsoftonline.com/organizations/adminconsent?client_id=CLIENT_ID`

Replace `CLIENT_ID` with the application id. Do not put the secret in that URL.

## Delegated permissions for console sign-in

Used only for the OpenID Connect login, and only the scopes below.

| Scope | Why |
| --- | --- |
| `openid` | Sign the user in. |
| `profile` | Display name. |
| `email` | Mail address, when the directory provides one. |
| `User.Read` | Read the signed-in user's own profile. |

The authority is `https://login.microsoftonline.com/{ENTRA_TENANT_ID}`. The redirect URI is taken only from `ENTRA_REDIRECT_URI`. It is not built from the request host. The id token is checked for RS256, audience (the client id), issuer (`https://login.microsoftonline.com/{tid}/v2.0`), expiry, nonce, and tenant allowlist. App roles map to console roles. A directory user with no app role is signed in as `requester`. State and nonce are bound to an HttpOnly cookie. After login the browser is sent to `/`. The active organization comes from a membership row for that user. The `usbc_tenant` cookie only chooses among organizations that row already allows.

Register both of these Web redirect URIs on the app:

- `{origin}/api/v1/auth/entra/callback` — sign-in return. Set `ENTRA_REDIRECT_URI` to this exact value.
- `{origin}/api/v1/auth/entra/consent/callback` — admin-consent return. Set `ENTRA_CONSENT_REDIRECT_URI` when it differs from the sign-in URI with the path swapped. A missing consent URI produces `AADSTS50011`.

A hosted console can use the platform sign-in. Microsoft sign-in is the option for a customer who runs the server themselves (`USBC_AUTH=entra`). Admin consent for Graph, Intune, and Purview starts from the Connectors page (`/connectors`) with one **Grant Microsoft Admin Consent** button. The Directory and DLP pages link there. There is no password form in this app.

## Environment

| Variable | Purpose |
| --- | --- |
| `ENTRA_CLIENT_ID` | Application (client) id of the multi-tenant registration. |
| `ENTRA_CLIENT_SECRET` | A client secret from that registration. |
| `ENTRA_TENANT_ID` | The only directory used for sign-in and, unless `ENTRA_TENANT_ALLOWLIST` adds more, the only directory used for Graph. |
| `ENTRA_REDIRECT_URI` | The exact `https` callback registered on the app, ending in `/api/v1/auth/entra/callback`. |
| `ENTRA_CONSENT_REDIRECT_URI` | Optional. The exact admin-consent callback, ending in `/api/v1/auth/entra/consent/callback`. When unset, the console swaps the path on `ENTRA_REDIRECT_URI`. |
| `USBC_SESSION_SECRET` | At least 16 characters. Signs the Microsoft session cookie. Console and gateway must share this value. If it is unset, the process persists a generated key under `USBC_SECRETS_DIR`. |
| `USBC_AUDIT_KEY` | At least 16 characters. Seals the audit hash chain. Console and gateway must share this value. |
| `USBC_AUTH` | Set to `entra` when this console's login is Microsoft instead of the local demo viewer. |

Set the four `ENTRA_*` values in the host's secret store. Do not paste them into chat, a file in the repository, or `NEXT_PUBLIC_*`.

## On-prem Active Directory

Groups can also come from Active Directory. The connector is read-only LDAPS. It searches security groups under the base DN saved on the organization, then expands nested membership with matching rule `1.2.840.113556.1.4.1941`. A group's id is its SID when the directory returns one.

| Variable | Purpose |
| --- | --- |
| `AD_LDAPS_URL` | `ldaps://` address of a domain controller, for example `ldaps://dc.example:636`. Plain LDAP is refused. |
| `AD_BIND_DN` | Distinguished name of a read-only account. |
| `AD_BIND_PASSWORD` | Password for that account. |

The LDAPS URL, bind DN, bind password, and base DN (`DC=corp,DC=example`) can be saved on the Connectors page. The password is stored on the server and is never returned. Environment variables remain a fallback when tenant settings are empty. Certificate checks stay on, and the minimum TLS version is 1.2. Preview, a missing bind, and the sample base DNs (`DC=demo,DC=lab`, `DC=northwind,DC=local`) never open a connection.

The Windows agent also sends the domain groups on its own token. A computer matches an Active Directory group by hostname, by a reported SID or name, or by the group's sAMAccountName. Linux computers do not send that list.

## Demo directory

Sample directory ids are `11111111-2222-4333-8444-555555555555` (Demo Lab) and `aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee` (Northwind Metals). Entra groups include Lab staff, Access approvers, Finance USB exceptions, and Plant floor kiosks. Active Directory groups include Lab computers, Plant PCs, Shop floor computers (Plant PCs is nested inside it), and AD access approvers. Intune rows for enrolled computers are compliant or not compliant as labeled. A computer that is not in Intune, such as the lab jump box, is managed by the agent. The sample approver groups include `sample-admin` and the dev viewer `user:dev`. A different member id is rejected when the policy names that group. An empty approver group cannot approve.
