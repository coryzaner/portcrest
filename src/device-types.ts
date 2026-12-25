import { classLabel, serialLabel, usbFriendlyName } from "./usb-ids.js";
import type { DeviceRow, StoredEvent } from "./store.js";

export type DeviceTypeRow = {
  key: string;
  classLabel: string;
  friendlyName: string;
  vendorId: string;
  productId: string;
  serial: string;
  serialLabel: string;
  endpointCount: number;
  mounts: number;
  blocks: number;
  lastSeen: string;
};

export function deviceTypeReport(devices: DeviceRow[], events: StoredEvent[], classFilter = ""): DeviceTypeRow[] {
  const grouped = new Map<string, DeviceTypeRow & { endpoints: Set<string> }>();
  for (const device of devices) {
    const key = `${device.vendorId}:${device.productId}:${device.serial || ""}:${device.className}`;
    const current = grouped.get(key) || {
      key,
      classLabel: classLabel(device.className),
      friendlyName: usbFriendlyName({ vendorId: device.vendorId, productId: device.productId, name: device.name, className: device.className }).label,
      vendorId: device.vendorId,
      productId: device.productId,
      serial: device.serial,
      serialLabel: serialLabel(device.serial),
      endpointCount: 0,
      mounts: 0,
      blocks: 0,
      lastSeen: device.lastSeenAt,
      endpoints: new Set<string>(),
    };
    current.endpoints.add(device.endpointId);
    if (device.lastSeenAt > current.lastSeen) current.lastSeen = device.lastSeenAt;
    grouped.set(key, current);
  }
  for (const event of events) {
    if (!event.vendorId && !event.productId) continue;
    const key = `${event.vendorId}:${event.productId}:${event.serial || ""}:${event.class}`;
    const current = grouped.get(key);
    if (!current) continue;
    if (event.type === "device.blocked" || event.decision === "block") current.blocks += 1;
    if (event.type === "device.allowed" || event.type === "storage.used" || event.decision === "allow") current.mounts += 1;
  }
  const wanted = classFilter.trim();
  return [...grouped.values()]
    .map(({ endpoints, ...row }) => ({ ...row, endpointCount: endpoints.size }))
    .filter((row) => !wanted || row.classLabel === wanted)
    .sort((a, b) => b.blocks - a.blocks || a.friendlyName.localeCompare(b.friendlyName));
}

export function deviceTypeCsv(rows: DeviceTypeRow[]): string {
  const header = "class,name,vid,pid,serial,endpoints,mounts,blocks,lastSeen";
  return [header, ...rows.map((row) => [row.classLabel, row.friendlyName, row.vendorId, row.productId, row.serialLabel, String(row.endpointCount), String(row.mounts), String(row.blocks), row.lastSeen].map(csv).join(","))].join("\n");
}

function csv(value: string): string {
  const text = value || "";
  if (/[",\n]/.test(text)) return `"${text.replace(/"/g, "\"\"")}"`;
  return text;
}
