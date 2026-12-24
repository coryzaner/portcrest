export const SETUP_PAYLOAD_BEGIN = "-----PORTCREST-SETUP-PAYLOAD-V1-----";
export const SETUP_PAYLOAD_END = "-----END-PORTCREST-SETUP-PAYLOAD-----";
export const SETUP_DOWNLOAD_TTL_MS = 24 * 60 * 60 * 1000;

export type SetupPayload = {
  v: 1;
  token: string;
  expiresAt: string;
  gateway?: string;
  console?: string;
};

export function stampSetupBinary(base: Buffer, payload: SetupPayload): Buffer {
  if (!payload.token.trim()) throw new Error("Enrollment token is required.");
  if (/PRIVATE KEY/i.test(payload.token) || /PRIVATE KEY/i.test(JSON.stringify(payload))) {
    throw new Error("Refusing to embed a private key.");
  }
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  if (body.length > 16 * 1024) throw new Error("Setup payload is too large.");
  return Buffer.concat([
    base,
    Buffer.from(`\n${SETUP_PAYLOAD_BEGIN}\n`, "utf8"),
    body,
    Buffer.from(`\n${SETUP_PAYLOAD_END}\n`, "utf8"),
  ]);
}

export function parseSetupPayload(exe: Buffer): SetupPayload | null {
  const end = exe.lastIndexOf(SETUP_PAYLOAD_END);
  if (end < 0) return null;
  const begin = exe.lastIndexOf(SETUP_PAYLOAD_BEGIN, end);
  if (begin < 0) return null;
  const body = exe.subarray(begin + SETUP_PAYLOAD_BEGIN.length, end).toString("utf8").trim();
  if (!body || body.length > 16 * 1024 || /PRIVATE KEY/i.test(body)) return null;
  try {
    const parsed = JSON.parse(body) as SetupPayload;
    if (parsed?.v !== 1 || typeof parsed.token !== "string" || !parsed.token.trim()) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function setupBinaryCandidates(cwd = process.cwd()): string[] {
  const extra = process.env.PORTCREST_SETUP_EXE || "";
  return [
    extra,
    `${cwd}/public/downloads/PortCrest-Setup.exe`,
    `${cwd}/.next/standalone/public/downloads/PortCrest-Setup.exe`,
  ].filter(Boolean);
}
