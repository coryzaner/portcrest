# SIEM and reports

Audit events leave the console as structured JSON. The same rows feed the reports page, the usage page, the access review, and an optional SIEM destination. The hash chain is unchanged. Scan details stay in the `detail` field.

## Stable fields

`eventTime`, `tenantId`, `computer`, `user`, `type`, `decision`, `vendorId`, `productId`, `serial`, `class`, `detail`, `source`, `seq`, `hash`.

A scan detail may also set `engine`, `engineVersion`, `signatureVersion`, `signatureAgeHours`, `filesScanned`, `detections`, `durationMs`, and `result`.

Event types include `device.blocked`, `device.allowed`, `scan.started`, `scan.clean`, `scan.infected`, `scan.failed`, `scan.incomplete`, `exception.created`, `exception.updated`, `exception.removed`, `exception.expired`, `exception.scan_exempt`, `jit.requested`, `jit.approved`, `jit.denied`, `jit.expired`, `storage.used`, `policy.updated`, `admin.signin`, `access.review.started`, `access.review.reminder`, `access.review.certified`, and `access.review.revoked`.

`admin.signin` is written from the Entra callback. Opening the demo console does not write it.

## Destinations

Configure destinations on the Connectors page. Nothing is sent when no destination is set. Each destination can emit JSON, CEF, or LEEF.

- Syslog over TLS: `USBC_SIEM_SYSLOG_HOST` and `USBC_SIEM_SYSLOG_PORT`. The payload is RFC5424 and the message is the JSON record. CEF is available from the same record (`CEF:0|USB Control|...`).
- HTTPS webhook, including Splunk HEC: `USBC_SIEM_WEBHOOK_URL` and `USBC_SIEM_HEC_TOKEN`. The body is `{ "time", "sourcetype": "usbcontrol:audit", "event" }`.
- Microsoft Sentinel: `USBC_SENTINEL_DCE_ENDPOINT`, `USBC_SENTINEL_DCR_RULE_ID`, `USBC_SENTINEL_STREAM`, and `USBC_SENTINEL_USE_MANAGED_IDENTITY`. The request is `POST {dce}/dataCollectionRules/{dcr}/streams/{stream}?api-version=2023-01-01` with a token for `https://monitor.azure.com/`. The token is not written to the log.

The console sends a queued row when the audit event is written, and again on a later audit write after the backoff. There is no background timer. Retries wait 1 second, 5 seconds, 30 seconds, 2 minutes, and 10 minutes. After five failures the row is dead-lettered in the `records` table. Values for `token`, `password`, `secret`, `authorization`, `code`, and `unlockKey` are redacted before a record is stored. The Sentinel token and the webhook token are request headers only. They are not written to the log or the dead-letter row. Sentinel is used only when `USBC_SENTINEL_USE_MANAGED_IDENTITY` is set, and the token is read from the instance metadata service for `https://monitor.azure.com/`.

## Reports, usage, and review

Reports count blocked attempts by person, drive, and computer, scan results, temporary access, policy changes, exception events, and agent coverage (enrolled, seen in 15 minutes, not seen in a day). CSV and PDF exports are on the reports page.

Usage lists who used USB storage, when, which computer, read or write, and the volume size when the agent knows it. There is no file list, because there is no minifilter. Date filters and a saved CSV are on the usage page. The console does not send mail.

Access review builds a campaign from group rules, person exceptions, drive exceptions, computer exceptions, and unexpired temporary access. A reviewer certifies or revokes each row with a reason. Revoking a person or computer exception removes it. Revoking temporary access expires the grant. Revoking group access adds a per-user deny and names the group owner. A campaign can remind once and, if configured, revoke unanswered rows after the due date. Every decision is on the audit chain.
