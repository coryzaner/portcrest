import type { DirectorySnapshot, Endpoint } from "./store.js";

export type CoverageRow = {
  hostname: string;
  os: string;
  source: "entra" | "intune" | "ad" | "directory";
  lastSeen: string;
  enrolled: boolean;
  endpointId: string;
};

export type CoverageReport = {
  directoryDevices: number;
  enrolled: number;
  missing: number;
  coveragePct: number;
  rows: CoverageRow[];
  missingRows: CoverageRow[];
};

export function coverageReport(endpoints: Endpoint[], snapshot: DirectorySnapshot | null | undefined): CoverageReport {
  const live = endpoints.filter((row) => !row.sample && !row.revokedAt);
  const byHost = new Map(live.map((row) => [row.hostname.trim().toLowerCase(), row]));
  const seen = new Map<string, CoverageRow>();
  for (const device of snapshot?.intuneDevices || []) {
    const hostname = (device.name || "").trim();
    if (!hostname) continue;
    const key = hostname.toLowerCase();
    const match = byHost.get(key);
    seen.set(key, {
      hostname,
      os: device.os || "",
      source: "intune",
      lastSeen: device.lastSync || device.enrolledAt || "",
      enrolled: Boolean(match),
      endpointId: match?.id || "",
    });
  }
  for (const group of snapshot?.groups || []) {
    if (group.source !== "ad") continue;
    for (const member of group.memberIds || []) {
      const hostname = member.trim();
      if (!hostname || hostname.includes("@") || hostname.startsWith("S-1-")) continue;
      const key = hostname.toLowerCase();
      if (seen.has(key)) continue;
      const match = byHost.get(key);
      seen.set(key, {
        hostname,
        os: match?.os || "",
        source: "ad",
        lastSeen: match?.lastSeenAt || "",
        enrolled: Boolean(match),
        endpointId: match?.id || "",
      });
    }
  }
  for (const endpoint of live) {
    const key = endpoint.hostname.trim().toLowerCase();
    if (seen.has(key)) {
      const row = seen.get(key)!;
      row.enrolled = true;
      row.endpointId = endpoint.id;
      row.os = row.os || endpoint.os;
      row.lastSeen = row.lastSeen || endpoint.lastSeenAt;
      continue;
    }
    seen.set(key, {
      hostname: endpoint.hostname,
      os: endpoint.os,
      source: "directory",
      lastSeen: endpoint.lastSeenAt,
      enrolled: true,
      endpointId: endpoint.id,
    });
  }
  const rows = [...seen.values()].sort((a, b) => a.hostname.localeCompare(b.hostname));
  const missingRows = rows.filter((row) => !row.enrolled);
  const directoryDevices = rows.length;
  const enrolled = rows.filter((row) => row.enrolled).length;
  return {
    directoryDevices,
    enrolled,
    missing: missingRows.length,
    coveragePct: directoryDevices === 0 ? 0 : Math.round((enrolled / directoryDevices) * 100),
    rows,
    missingRows,
  };
}

export function coverageCsv(report: CoverageReport): string {
  const header = "hostname,os,source,lastSeen,enrolled,endpointId";
  const lines = report.rows.map((row) => [row.hostname, row.os, row.source, row.lastSeen, row.enrolled ? "yes" : "no", row.endpointId].map(csv).join(","));
  return [header, ...lines].join("\n");
}

function csv(value: string): string {
  const text = value || "";
  if (/[",\n]/.test(text)) return `"${text.replace(/"/g, "\"\"")}"`;
  return text;
}
