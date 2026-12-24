import type { ChainedEvent } from "./chain.js";

const COLUMNS = ["seq", "recordedAt", "observedAt", "endpointId", "type", "decision", "ruleId", "detail", "actor", "vendorId", "productId", "serial", "class", "deviceName", "grantId", "source", "prevHash", "hash"] as const;

function cell(value: string): string {
  const text = value ?? "";
  const guarded = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${guarded.replace(/"/g, '""')}"`;
}

/** Evidence export. Unlock codes are not a column and are not stored on these rows. */
export function eventsCsv(events: ChainedEvent[]): string {
  const lines = [COLUMNS.join(",")];
  for (const event of events) {
    lines.push(COLUMNS.map((key) => cell(String(event[key] ?? ""))).join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}
