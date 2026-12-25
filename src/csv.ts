import type { ChainedEvent } from "./chain.js";

const COLUMNS = ["seq", "recordedAt", "observedAt", "endpointId", "type", "decision", "ruleId", "detail", "actor", "vendorId", "productId", "serial", "class", "deviceName", "grantId", "source", "prevHash", "hash"] as const;

export function csvCell(value: string): string {
  const text = value ?? "";
  const guarded = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${guarded.replace(/"/g, '""')}"`;
}

function cell(value: string): string {
  return csvCell(value);
}

/** Evidence export. Unlock codes are not a column and are not stored on these rows. */
export function eventsCsv(events: ChainedEvent[]): string {
  const lines = [COLUMNS.join(",")];
  for (const event of events) {
    lines.push(COLUMNS.map((key) => cell(String(event[key] ?? ""))).join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}
