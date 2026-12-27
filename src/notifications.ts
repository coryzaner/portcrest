import { createHmac, timingSafeEqual } from "node:crypto";
import { request as httpsRequest } from "node:https";
import { resolvePublicWebhook, type LookupImpl } from "./webhook-guard.js";

export const NOTIFY_CHANNEL_KIND = "notify-channel";
export const NOTIFY_DELIVERY_KIND = "notify-delivery";

export const NOTIFY_EVENTS = [
  "exception.requested",
  "exception.approved",
  "exception.denied",
  "exception.ended",
  "policy.updated",
  "policy.rolled_back",
] as const;

export type NotifyEvent = (typeof NOTIFY_EVENTS)[number];
export type NotifyChannelKind = "teams" | "slack" | "webhook" | "email";

export type NotifyChannel = {
  id: string;
  tenantId: string;
  name: string;
  kind: NotifyChannelKind;
  enabled: boolean;
  events: NotifyEvent[];
  url: string;
  secret: string;
  emailTo: string;
  smtpHost: string;
  smtpPort: number;
  smtpUser: string;
  smtpPass: string;
  smtpFrom: string;
  updatedAt: string;
};

export type PublicNotifyChannel = Omit<NotifyChannel, "url" | "secret" | "smtpPass"> & {
  urlMasked: string;
  urlSet: boolean;
  secretSet: boolean;
  secretMasked: string;
  smtpPassSet: boolean;
  smtpPassMasked: string;
};

export type NotifyDelivery = {
  id: string;
  tenantId: string;
  channelId: string;
  eventType: string;
  statusCode: number;
  latencyMs: number;
  error: string;
  createdAt: string;
};

export type NotifyPayload = {
  event: NotifyEvent | "notification.test";
  tenantId: string;
  occurredAt: string;
  summary: string;
  data: Record<string, unknown>;
};

export type NotifyTransport = {
  fetch: typeof fetch;
  lookup?: LookupImpl;
};

const MASK = "••••••••";

export function isNotifyEvent(value: string): value is NotifyEvent {
  return (NOTIFY_EVENTS as readonly string[]).includes(value);
}

export function channelKind(value: string): NotifyChannelKind {
  if (value === "teams" || value === "slack" || value === "email") return value;
  return "webhook";
}

export function maskSecret(value: string): string {
  return value ? MASK : "";
}

export function maskUrl(value: string): string {
  if (!value) return "";
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.host}/••••`;
  } catch {
    return MASK;
  }
}

export function publicChannel(row: NotifyChannel): PublicNotifyChannel {
  const { url, secret, smtpPass, ...rest } = row;
  return {
    ...rest,
    urlMasked: maskUrl(url),
    urlSet: Boolean(url),
    secretSet: Boolean(secret),
    secretMasked: maskSecret(secret),
    smtpPassSet: Boolean(smtpPass),
    smtpPassMasked: maskSecret(smtpPass),
  };
}

export function keepSecret(incoming: string, existing: string, clear = false): string {
  if (clear) return "";
  const value = (incoming || "").trim();
  if (!value || value === MASK || value.includes("••••")) return existing;
  return value;
}

export function signWebhook(secret: string, timestamp: string, body: string): string {
  return createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
}

export function verifyWebhookSignature(secret: string, timestamp: string, body: string, signature: string): boolean {
  const expected = signWebhook(secret, timestamp, body);
  const left = Buffer.from(expected);
  const right = Buffer.from(signature || "");
  return left.length === right.length && timingSafeEqual(left, right);
}

export function formatChannelPayload(kind: NotifyChannelKind, payload: NotifyPayload): unknown {
  if (kind === "teams") return teamsPayload(payload);
  if (kind === "slack") return slackPayload(payload);
  if (kind === "email") {
    return {
      subject: `[PortCrest] ${payload.summary}`,
      text: `${payload.summary}\nEvent: ${payload.event}\nTenant: ${payload.tenantId}\nAt: ${payload.occurredAt}`,
      event: payload.event,
      data: payload.data,
    };
  }
  return {
    product: "PortCrest",
    event: payload.event,
    tenantId: payload.tenantId,
    occurredAt: payload.occurredAt,
    summary: payload.summary,
    data: payload.data,
  };
}

export async function deliverChannel(
  channel: NotifyChannel,
  payload: NotifyPayload,
  transport: NotifyTransport = { fetch },
): Promise<{ statusCode: number; latencyMs: number; error: string }> {
  const started = Date.now();
  if (!channel.enabled) return { statusCode: 0, latencyMs: 0, error: "Channel is disabled." };
  try {
    if (channel.kind === "email" && !channel.url) {
      return { statusCode: 0, latencyMs: Date.now() - started, error: "Email delivery needs a webhook relay URL. SMTP is stored only as optional configuration." };
    }
    const resolved = await resolvePublicWebhook(channel.url, transport.lookup);
    const body = JSON.stringify(formatChannelPayload(channel.kind, payload));
    const timestamp = String(Math.floor(Date.now() / 1000));
    const headers: Record<string, string> = {
      "content-type": "application/json",
      "user-agent": "PortCrest-Notifications/1.0",
      "x-portcrest-timestamp": timestamp,
    };
    if (channel.secret) headers["x-portcrest-signature-256"] = `sha256=${signWebhook(channel.secret, timestamp, body)}`;
    const response = transport.fetch === fetch
      ? await pinnedWebhookPost(resolved.url, resolved.address, resolved.family, headers, body)
      : await transport.fetch(resolved.url.href, {
        method: "POST",
        headers,
        body,
        redirect: "error",
        signal: AbortSignal.timeout(5000),
      });
    if (response.status >= 300 && response.status < 400) {
      return { statusCode: response.status, latencyMs: Date.now() - started, error: "Redirects are not followed." };
    }
    const latencyMs = Date.now() - started;
    if (!response.ok) return { statusCode: response.status, latencyMs, error: `HTTP ${response.status}` };
    return { statusCode: response.status, latencyMs, error: "" };
  } catch (error) {
    const message = error instanceof Error ? error.message : "Delivery failed.";
    return { statusCode: 0, latencyMs: Date.now() - started, error: redactDeliveryError(message) };
  }
}

export function redactDeliveryError(value: string): string {
  return value
    .replace(/https:\/\/[^\s]+/gi, "https://••••")
    .replace(/(secret|token|password|authorization)=?[^\s]*/gi, "$1=[redacted]")
    .slice(0, 240);
}

function teamsPayload(payload: NotifyPayload) {
  return {
    type: "message",
    attachments: [{
      contentType: "application/vnd.microsoft.card.adaptive",
      content: {
        $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
        type: "AdaptiveCard",
        version: "1.4",
        body: [
          { type: "TextBlock", weight: "Bolder", text: "PortCrest notification", wrap: true },
          { type: "TextBlock", text: payload.summary, wrap: true },
          { type: "TextBlock", text: `Event: ${payload.event}`, wrap: true, isSubtle: true },
        ],
      },
    }],
  };
}

export function pinnedWebhookPost(url: URL, address: string, family: 4 | 6, headers: Record<string, string>, body: string): Promise<Response> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest({
      protocol: "https:",
      hostname: address,
      servername: url.hostname.replace(/^\[|\]$/g, ""),
      port: url.port || 443,
      path: `${url.pathname}${url.search}`,
      method: "POST",
      headers: { ...headers, host: url.host },
      timeout: 5000,
      lookup: (_hostname, _options, callback) => callback(null, address, family),
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
      res.on("end", () => {
        resolve(new Response(Buffer.concat(chunks), { status: res.statusCode || 0, headers: res.headers as HeadersInit }));
      });
    });
    req.on("timeout", () => {
      req.destroy();
      reject(new Error("The webhook request timed out."));
    });
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

function slackPayload(payload: NotifyPayload) {
  return {
    text: payload.summary,
    blocks: [
      { type: "header", text: { type: "plain_text", text: "PortCrest notification" } },
      { type: "section", text: { type: "mrkdwn", text: `*${payload.summary}*\nEvent: \`${payload.event}\`` } },
    ],
  };
}
