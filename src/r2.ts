import { createHash, createHmac } from "node:crypto";

function hmac(key: Buffer | string, value: string): Buffer {
  return createHmac("sha256", key).update(value, "utf8").digest();
}

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function amzDate(now: Date): { stamp: string; date: string } {
  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return { stamp: iso.slice(0, 15) + "Z", date: iso.slice(0, 8) };
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
}

/** AWS Signature Version 4 query-string auth for Cloudflare R2 (S3-compatible). */
export function signedR2Url(input: {
  method: string;
  accountId?: string;
  endpoint?: string;
  bucket: string;
  key: string;
  accessKeyId: string;
  secretAccessKey: string;
  expiresSeconds?: number;
  now?: Date;
  region?: string;
}): string {
  const now = input.now || new Date();
  const { stamp, date } = amzDate(now);
  const region = input.region || "auto";
  const service = "s3";
  const expires = Math.max(1, Math.min(input.expiresSeconds || 120, 3600));
  const host = (input.endpoint || "").replace(/^https?:\/\//, "").replace(/\/$/, "")
    || `${input.accountId}.r2.cloudflarestorage.com`;
  const key = input.key.replace(/^\/+/, "");
  const canonicalUri = `/${input.bucket}/${key.split("/").map(encodeRfc3986).join("/")}`;
  const credential = `${input.accessKeyId}/${date}/${region}/${service}/aws4_request`;
  const query: Record<string, string> = {
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": credential,
    "X-Amz-Date": stamp,
    "X-Amz-Expires": String(expires),
    "X-Amz-SignedHeaders": "host",
  };
  const canonicalQuery = Object.keys(query).sort().map((name) => `${encodeRfc3986(name)}=${encodeRfc3986(query[name])}`).join("&");
  const canonicalRequest = [
    input.method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    `host:${host}\n`,
    "host",
    "UNSIGNED-PAYLOAD",
  ].join("\n");
  const stringToSign = ["AWS4-HMAC-SHA256", stamp, `${date}/${region}/${service}/aws4_request`, sha256Hex(canonicalRequest)].join("\n");
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${input.secretAccessKey}`, date), region), service), "aws4_request");
  const signature = createHmac("sha256", signingKey).update(stringToSign, "utf8").digest("hex");
  return `https://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

export function r2ObjectUrl(input: { accountId?: string; endpoint?: string; bucket: string; key: string }): string {
  const host = (input.endpoint || "").replace(/^https?:\/\//, "").replace(/\/$/, "")
    || `${input.accountId}.r2.cloudflarestorage.com`;
  return `https://${host}/${input.bucket}/${input.key.replace(/^\/+/, "")}`;
}
