export type SiemEvent = {
  eventTime: string;
  tenantId: string;
  computer: string;
  user: string;
  type: string;
  decision: string;
  vendorId: string;
  productId: string;
  serial: string;
  class: string;
  detail: string;
  source: string;
  seq: number;
  hash: string;
  engine?: string;
  engineVersion?: string;
  signatureVersion?: string;
  signatureAgeHours?: number;
  filesScanned?: number;
  detections?: unknown;
  durationMs?: number;
  result?: string;
};

const SECRET = /(^|[^A-Za-z0-9])(token|password|secret|authorization|code|unlockKey)("?\s*[:=]\s*)(?:"[^"]*"|[^\s,;}]+)/gi;

export function redact(value: string): string {
  return value.replace(SECRET, "$1$2$3[redacted]");
}

export function toSiem(event: {
  recordedAt: string;
  tenantId: string;
  actor: string;
  type: string;
  decision: string;
  vendorId: string;
  productId: string;
  serial: string;
  class: string;
  detail: string;
  source: string;
  seq: number;
  hash: string;
  deviceName?: string;
}): SiemEvent {
  const detail = redact(event.detail || "");
  const email = event.actor.includes("@") ? event.actor : "";
  const row: SiemEvent = {
    eventTime: event.recordedAt,
    tenantId: event.tenantId,
    computer: event.source === "agent" ? event.actor : (event.deviceName || ""),
    user: email,
    type: event.type,
    decision: event.decision,
    vendorId: event.vendorId,
    productId: event.productId,
    serial: event.serial,
    class: event.class,
    detail,
    source: event.source,
    seq: event.seq,
    hash: event.hash,
  };
  if (detail.startsWith("{")) {
    try {
      const parsed = JSON.parse(event.detail) as Record<string, unknown>;
      if (typeof parsed.engine === "string") row.engine = parsed.engine;
      if (typeof parsed.engineVersion === "string") row.engineVersion = parsed.engineVersion;
      if (typeof parsed.signatureVersion === "string") row.signatureVersion = parsed.signatureVersion;
      if (typeof parsed.signatureAgeHours === "number") row.signatureAgeHours = parsed.signatureAgeHours;
      if (typeof parsed.filesScanned === "number") row.filesScanned = parsed.filesScanned;
      if (parsed.detections !== undefined) row.detections = parsed.detections;
      if (typeof parsed.durationMs === "number") row.durationMs = parsed.durationMs;
      if (typeof parsed.result === "string") row.result = parsed.result;
      if (typeof parsed.user === "string") row.user = parsed.user;
      if (typeof parsed.computer === "string") row.computer = parsed.computer;
    } catch {
      // Detail stays a string when it is not a scan record.
    }
  }
  return row;
}

export function toCef(event: SiemEvent): string {
  const fields = [
    `rt=${event.eventTime}`,
    `suser=${cefEscape(event.user)}`,
    `shost=${cefEscape(event.computer)}`,
    `cs1=${cefEscape(event.detail)}`,
    `cs1Label=detail`,
    `cs2=${cefEscape(event.serial)}`,
    `cs2Label=serial`,
  ];
  return `CEF:0|USB Control|USB Control|1|${cefEscape(event.type)}|${cefEscape(event.type)}|${severity(event.decision)}|${fields.join(" ")}`;
}

export function toLeef(event: SiemEvent): string {
  const fields = [
    `devTime=${leefEscape(event.eventTime)}`,
    `usrName=${leefEscape(event.user)}`,
    `identHostName=${leefEscape(event.computer)}`,
    `src=${leefEscape(event.serial)}`,
    `msg=${leefEscape(event.detail)}`,
    `sev=${severity(event.decision)}`,
  ];
  return `LEEF:2.0|USB Control|USB Control|1.0|${leefEscape(event.type)}|${fields.join("\t")}`;
}

export type SiemFormat = "json" | "cef" | "leef";

export function siemFormat(value: unknown): SiemFormat {
  if (value === "cef" || value === "leef") return value;
  return "json";
}

export function formatSiemPayload(event: SiemEvent, format: SiemFormat = "json"): string {
  if (format === "cef") return toCef(event);
  if (format === "leef") return toLeef(event);
  return JSON.stringify(event);
}

export function toSyslog(event: SiemEvent, hostname = "usb-control", format: SiemFormat = "json"): string {
  return `<134>1 ${event.eventTime} ${hostname} usbcontrol - - - ${formatSiemPayload(event, format)}`;
}

export function toHec(event: SiemEvent): { time: number; sourcetype: string; event: SiemEvent } {
  const parsed = Date.parse(event.eventTime);
  return { time: Number.isFinite(parsed) ? Math.floor(parsed / 1000) : Math.floor(Date.now() / 1000), sourcetype: "usbcontrol:audit", event };
}

const BACKOFF = [1000, 5000, 30000, 120000, 600000];

export function backoffMs(attempt: number): number {
  return BACKOFF[Math.max(0, Math.min(attempt, BACKOFF.length - 1))];
}

export function deliveryState(attempt: number, ok: boolean): "sent" | "retry" | "dead" {
  if (ok) return "sent";
  if (attempt >= 5) return "dead";
  return "retry";
}

export function sentinelRequest(token: string, endpoint: string, ruleId: string, stream: string, events: SiemEvent[]) {
  const base = endpoint.replace(/\/$/, "");
  return {
    url: `${base}/dataCollectionRules/${encodeURIComponent(ruleId)}/streams/${encodeURIComponent(stream)}?api-version=2023-01-01`,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(events),
  };
}

export function managedIdentityResource(): string {
  return "https://monitor.azure.com/";
}

export type SiemDestinationKind = "webhook" | "splunk" | "sentinel" | "syslog";

export type SiemDestination = {
  id: string;
  tenantId: string;
  name: string;
  kind: SiemDestinationKind;
  enabled: boolean;
  url: string;
  token: string;
  host: string;
  port: number;
  sentinelRuleId: string;
  sentinelStream: string;
  useManagedIdentity: boolean;
  format?: SiemFormat;
  lastError: string;
  lastSuccessAt: string;
  updatedAt: string;
};

export type PublicSiemDestination = Omit<SiemDestination, "token"> & { tokenSet: boolean; tokenMasked: string };

export function siemEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(env.USBC_SIEM_SYSLOG_HOST || env.USBC_SIEM_WEBHOOK_URL || sentinelConfigured(env));
}

export function maskSecret(value: string): string {
  return value ? "••••••••" : "";
}

export function publicDestination(row: SiemDestination): PublicSiemDestination {
  const { token, ...rest } = row;
  return { ...rest, format: siemFormat(row.format), tokenSet: Boolean(token), tokenMasked: maskSecret(token) };
}

export function destinationKind(value: string): SiemDestinationKind {
  if (value === "splunk" || value === "sentinel" || value === "syslog") return value;
  return "webhook";
}

export function sentinelConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(env.USBC_SENTINEL_DCE_ENDPOINT && env.USBC_SENTINEL_DCR_RULE_ID && env.USBC_SENTINEL_STREAM && env.USBC_SENTINEL_USE_MANAGED_IDENTITY);
}

export type SiemTransport = {
  syslog: (payload: string) => Promise<boolean>;
  syslogTo?: (host: string, port: number, payload: string) => Promise<boolean>;
  webhook: (url: string, token: string, body: string) => Promise<boolean>;
  sentinel: (request: { url: string; headers: Record<string, string>; body: string }) => Promise<boolean>;
  token: () => Promise<string>;
};

export type SiemJob = { attempt: number; state: "retry" | "sent" | "dead"; nextAt: string; event: SiemEvent };

/** Sends one event to every configured destination. A failure is false and carries no token or response body. */
export async function deliverSiem(event: SiemEvent, env: NodeJS.ProcessEnv, transport: SiemTransport): Promise<boolean> {
  try {
    if (env.USBC_SIEM_SYSLOG_HOST) {
      if (!await transport.syslog(toSyslog(event))) return false;
    }
    if (env.USBC_SIEM_WEBHOOK_URL) {
      if (!await transport.webhook(env.USBC_SIEM_WEBHOOK_URL, env.USBC_SIEM_HEC_TOKEN || "", JSON.stringify(toHec(event)))) return false;
    }
    if (sentinelConfigured(env)) {
      const token = await transport.token();
      if (!token) return false;
      const request = sentinelRequest(token, env.USBC_SENTINEL_DCE_ENDPOINT || "", env.USBC_SENTINEL_DCR_RULE_ID || "", env.USBC_SENTINEL_STREAM || "", [event]);
      if (!await transport.sentinel({ url: request.url, headers: request.headers, body: request.body })) return false;
    }
    return Boolean(env.USBC_SIEM_SYSLOG_HOST || env.USBC_SIEM_WEBHOOK_URL || sentinelConfigured(env));
  } catch {
    return false;
  }
}

export async function deliverDestination(event: SiemEvent, destination: SiemDestination, transport: SiemTransport): Promise<boolean> {
  if (!destination.enabled) return true;
  try {
    if (destination.kind === "syslog") {
      const payload = toSyslog(event, "usb-control", siemFormat(destination.format));
      if (transport.syslogTo) return await transport.syslogTo(destination.host, destination.port, payload);
      return await transport.syslog(payload);
    }
    if (destination.kind === "sentinel") {
      const token = destination.useManagedIdentity ? await transport.token() : destination.token;
      if (!token) return false;
      const request = sentinelRequest(token, destination.url, destination.sentinelRuleId, destination.sentinelStream, [event]);
      return await transport.sentinel({ url: request.url, headers: request.headers, body: request.body });
    }
    const format = siemFormat(destination.format);
    const body = destination.kind === "splunk"
      ? JSON.stringify(format === "json" ? toHec(event) : { time: Math.floor(Date.now() / 1000), sourcetype: "usbcontrol:audit", event: formatSiemPayload(event, format) })
      : format === "json" ? JSON.stringify(event) : formatSiemPayload(event, format);
    const header = destination.kind === "splunk" && destination.token ? `Splunk ${destination.token}` : destination.token;
    return await transport.webhook(destination.url, header, body);
  } catch {
    return false;
  }
}

export function liveSiemTransport(env: NodeJS.ProcessEnv = process.env): SiemTransport {
  return {
    syslog: (payload) => sendSyslog(env.USBC_SIEM_SYSLOG_HOST || "", Number(env.USBC_SIEM_SYSLOG_PORT || 6514), payload),
    syslogTo: (host, port, payload) => sendSyslog(host, port, payload),
    webhook: (url, token, body) => postJson(url, body, token ? { Authorization: token.startsWith("Splunk ") || token.startsWith("Bearer ") ? token : `Bearer ${token}` } : {}),
    sentinel: (request) => postJson(request.url, request.body, request.headers),
    token: () => imdsToken(),
  };
}

async function sendSyslog(host: string, port: number, payload: string): Promise<boolean> {
  if (!host) return false;
  const tls = await import("node:tls");
  return new Promise((resolve) => {
    let settled = false;
    let failed = false;
    const finish = (ok: boolean) => { if (!settled) { settled = true; resolve(ok); } };
    const socket = tls.connect({ host, port, servername: host, timeout: 5000 }, () => {
      socket.write(`${payload}\n`, () => socket.end());
    });
    socket.on("error", () => { failed = true; finish(false); });
    socket.on("timeout", () => { failed = true; socket.destroy(); finish(false); });
    socket.on("close", () => finish(!failed));
  });
}

async function postJson(url: string, body: string, headers: Record<string, string>): Promise<boolean> {
  try {
    const response = await fetch(url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body, signal: AbortSignal.timeout(5000) });
    return response.ok;
  } catch {
    return false;
  }
}

async function imdsToken(): Promise<string> {
  try {
    const url = `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${encodeURIComponent(managedIdentityResource())}`;
    const response = await fetch(url, { headers: { Metadata: "true" }, signal: AbortSignal.timeout(2000) });
    if (!response.ok) return "";
    const body = await response.json() as { access_token?: string };
    return body.access_token || "";
  } catch {
    return "";
  }
}

function cefEscape(value: string): string {
  return (value || "").replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/=/g, "\\=").replace(/\n/g, " ");
}

function leefEscape(value: string): string {
  return (value || "").replace(/\\/g, "\\\\").replace(/\t/g, " ").replace(/\n/g, " ").replace(/=/g, "\\=");
}

function severity(decision: string): number {
  if (decision === "block") return 7;
  if (decision === "allow") return 3;
  return 5;
}
