import { csvCell } from "./csv.js";
import { classLabel, serialLabel, usbFriendlyName } from "./usb-ids.js";
import { deviceStatsFromEvents, type DeviceEventStat } from "./event-query.js";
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
  return deviceTypeReportFromStats(devices, deviceStatsFromEvents(events), classFilter);
}

export function deviceTypeReportFromStats(devices: DeviceRow[], stats: DeviceEventStat[], classFilter = ""): DeviceTypeRow[] {
  const grouped = groupDevices(devices);
  applyDeviceStats(grouped, stats);
  return finishDeviceTypeReport(grouped, classFilter);
}

function groupDevices(devices: DeviceRow[]) {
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
  return grouped;
}

function applyDeviceStats(grouped: Map<string, DeviceTypeRow & { endpoints: Set<string> }>, stats: DeviceEventStat[]) {
  for (const event of stats) {
    const key = `${event.vendorId}:${event.productId}:${event.serial || ""}:${event.className}`;
    const current = grouped.get(key);
    if (!current) continue;
    current.blocks += event.blocks;
    current.mounts += event.mounts;
  }
}

function finishDeviceTypeReport(grouped: Map<string, DeviceTypeRow & { endpoints: Set<string> }>, classFilter: string) {
  const wanted = classFilter.trim();
  return [...grouped.values()]
    .map(({ endpoints, ...row }) => ({ ...row, endpointCount: endpoints.size }))
    .filter((row) => !wanted || row.classLabel === wanted)
    .sort((a, b) => b.blocks - a.blocks || a.friendlyName.localeCompare(b.friendlyName));
}

export function deviceTypeCsv(rows: DeviceTypeRow[]): string {
  const header = "class,name,vid,pid,serial,endpoints,mounts,blocks,lastSeen";
  return [header, ...rows.map((row) => [row.classLabel, row.friendlyName, row.vendorId, row.productId, row.serialLabel, String(row.endpointCount), String(row.mounts), String(row.blocks), row.lastSeen].map((value) => csvCell(value)).join(","))].join("\n");
}
