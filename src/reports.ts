export type ReportEvent = {
  type: string;
  decision: string;
  actor: string;
  serial: string;
  vendorId: string;
  productId: string;
  endpointId?: string;
  detail?: string;
};

export type ReportEndpoint = { lastSeenAt: string; revokedAt?: string; hostname?: string; id?: string };

export function summarize(events: ReportEvent[], endpoints: ReportEndpoint[], names = new Map<string, string>(), now = Date.now()) {
  const blocked = events.filter((event) => event.type === "device.blocked" || event.decision === "block" && event.type.startsWith("device."));
  const count = (key: (event: ReportEvent) => string) => {
    const map = new Map<string, number>();
    for (const event of blocked) {
      const label = key(event) || "unknown";
      map.set(label, (map.get(label) || 0) + 1);
    }
    return [...map.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
  };
  const scans = { clean: 0, infected: 0, failed: 0, incomplete: 0, exempt: 0 };
  for (const event of events) {
    if (event.type === "scan.clean") scans.clean += 1;
    if (event.type === "scan.infected") scans.infected += 1;
    if (event.type === "scan.failed") scans.failed += 1;
    if (event.type === "scan.incomplete") scans.incomplete += 1;
    if (event.type === "exception.scan_exempt" || event.type === "scan.exempt") scans.exempt += 1;
  }
  const enrolled = endpoints.filter((row) => !row.revokedAt);
  const onlineCutoff = now - 15 * 60_000;
  const staleCutoff = now - 24 * 3600_000;
  return {
    blockedByUser: count((event) => userOf(event)),
    blockedByDevice: count((event) => [event.vendorId, event.productId, event.serial].filter(Boolean).join(":") || "unknown"),
    blockedByComputer: count((event) => names.get(event.endpointId || "") || event.actor || "unknown"),
    scans,
    jit: events.filter((event) => event.type.startsWith("jit.")).length,
    policyChanges: events.filter((event) => event.type === "policy.updated").length,
    exceptions: events.filter((event) => event.type.startsWith("exception.")).length,
    reviews: events.filter((event) => event.type.startsWith("access.review.")).length,
    coverage: {
      enrolled: enrolled.length,
      online: enrolled.filter((row) => Date.parse(row.lastSeenAt) >= onlineCutoff).length,
      stale: enrolled.filter((row) => !Number.isFinite(Date.parse(row.lastSeenAt)) || Date.parse(row.lastSeenAt) < staleCutoff).length,
    },
  };
}

export function reportCsv(summary: ReturnType<typeof summarize>): string {
  const lines = ["section,key,count"];
  const add = (section: string, rows: { key: string; count: number }[]) => {
    for (const row of rows) lines.push([section, cell(row.key), String(row.count)].join(","));
  };
  add("blocked-user", summary.blockedByUser);
  add("blocked-device", summary.blockedByDevice);
  add("blocked-computer", summary.blockedByComputer);
  lines.push(`scans,clean,${summary.scans.clean}`);
  lines.push(`scans,infected,${summary.scans.infected}`);
  lines.push(`scans,failed,${summary.scans.failed}`);
  lines.push(`scans,incomplete,${summary.scans.incomplete}`);
  lines.push(`scans,exempt,${summary.scans.exempt}`);
  lines.push(`jit,grants,${summary.jit}`);
  lines.push(`policy,changes,${summary.policyChanges}`);
  lines.push(`exceptions,events,${summary.exceptions}`);
  lines.push(`coverage,enrolled,${summary.coverage.enrolled}`);
  lines.push(`coverage,online,${summary.coverage.online}`);
  lines.push(`coverage,stale,${summary.coverage.stale}`);
  return lines.join("\n");
}

function userOf(event: ReportEvent): string {
  if (event.actor.includes("@")) return event.actor;
  const match = (event.detail || "").match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  if (match) return match[0];
  return "Unresolved user";
}

function cell(value: string): string {
  const text = /^[=+\-@]/.test(value) ? `'${value}` : value;
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}
