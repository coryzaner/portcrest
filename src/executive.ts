export type ExecutiveSummary = {
  range: string;
  from: string;
  to: string;
  standing: { bucket: string; count: number }[];
  jit: number;
  standingTotal: number;
  jitRatio: number;
  approval: { medianMinutes: number | null; p90Minutes: number | null; decided: number };
  blockedByDay: { day: string; count: number }[];
  topUsers: { key: string; count: number }[];
  topEndpoints: { key: string; count: number }[];
  reviews: { open: number; closed: number; certified: number; revoked: number; pending: number };
};

type ExceptionRow = { kind: string; expiresAt: string; createdAt: string; access: string };
type GrantRow = { status: string; requestedAt: string; decidedAt: string; expiresAt: string };
type EventRow = { type: string; decision: string; actor: string; endpointId?: string; recordedAt: string; serial?: string };
type ReviewRow = { status: string; items: { decision: string }[] };

export function executiveSummary(input: {
  now: number;
  range: string;
  exceptions: ExceptionRow[];
  grants: GrantRow[];
  events: EventRow[];
  reviews: ReviewRow[];
  endpointNames?: Map<string, string>;
  blockedByDay?: { day: string; count: number }[];
  topUsers?: { key: string; count: number }[];
  topEndpoints?: { key: string; count: number }[];
}): ExecutiveSummary {
  const days = input.range === "24h" ? 1 : input.range === "7d" ? 7 : input.range === "90d" ? 90 : 30;
  const to = input.now;
  const from = to - days * 86400000;
  const standing = input.exceptions.filter((item) => item.access !== "deny");
  const buckets = [
    { bucket: "0-30", count: 0 },
    { bucket: "31-90", count: 0 },
    { bucket: "over-90", count: 0 },
    { bucket: "no-expiry", count: 0 },
  ];
  for (const item of standing) {
    if (!item.expiresAt) {
      buckets[3].count += 1;
      continue;
    }
    const ageDays = (to - Date.parse(item.createdAt || item.expiresAt)) / 86400000;
    if (!Number.isFinite(ageDays) || ageDays <= 30) buckets[0].count += 1;
    else if (ageDays <= 90) buckets[1].count += 1;
    else buckets[2].count += 1;
  }
  const jit = input.grants.filter((grant) => inWindow(grant.requestedAt, from, to));
  const minutes = jit.flatMap((grant) => {
    const start = Date.parse(grant.requestedAt);
    const end = Date.parse(grant.decidedAt);
    if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) return [];
    if (grant.status !== "approved" && grant.status !== "denied") return [];
    return [(end - start) / 60000];
  }).sort((a, b) => a - b);
  const blocked = input.events.filter((event) => (event.type === "device.blocked" || (event.decision === "block" && event.type.startsWith("device."))) && inWindow(event.recordedAt, from, to));
  const byDay = new Map<string, number>();
  for (let day = 0; day < days; day++) {
    const stamp = new Date(to - (days - 1 - day) * 86400000).toISOString().slice(0, 10);
    byDay.set(stamp, 0);
  }
  for (const event of blocked) {
    const stamp = event.recordedAt.slice(0, 10);
    if (byDay.has(stamp)) byDay.set(stamp, (byDay.get(stamp) || 0) + 1);
  }
  const users = count(blocked.map((event) => peopleKey(event.actor)));
  const endpoints = count(blocked.map((event) => input.endpointNames?.get(event.endpointId || "") || event.endpointId || "unknown"));
  const reviews = { open: 0, closed: 0, certified: 0, revoked: 0, pending: 0 };
  for (const campaign of input.reviews) {
    if (campaign.status === "open") reviews.open += 1;
    else reviews.closed += 1;
    for (const item of campaign.items) {
      if (item.decision === "certified") reviews.certified += 1;
      else if (item.decision === "revoked") reviews.revoked += 1;
      else reviews.pending += 1;
    }
  }
  const standingTotal = standing.length;
  return {
    range: `${days}d`,
    from: new Date(from).toISOString(),
    to: new Date(to).toISOString(),
    standing: buckets,
    jit: jit.length,
    standingTotal,
    jitRatio: standingTotal + jit.length === 0 ? 0 : jit.length / (standingTotal + jit.length),
    approval: { medianMinutes: percentile(minutes, 0.5), p90Minutes: percentile(minutes, 0.9), decided: minutes.length },
    blockedByDay: input.blockedByDay || [...byDay.entries()].map(([day, count]) => ({ day, count })),
    topUsers: input.topUsers || users.slice(0, 10),
    topEndpoints: input.topEndpoints || endpoints.slice(0, 10),
    reviews,
  };
}

function peopleKey(actor: string): string {
  const text = (actor || "").trim();
  if (!text || text.toLowerCase() === "unknown" || text.toLowerCase() === "unresolved user" || text.toLowerCase() === "no signed-in user") return "Unresolved user";
  return text;
}

function inWindow(at: string, from: number, to: number): boolean {
  const time = Date.parse(at);
  return Number.isFinite(time) && time >= from && time <= to;
}

function count(keys: string[]): { key: string; count: number }[] {
  const map = new Map<string, number>();
  for (const key of keys) map.set(key || "unknown", (map.get(key || "unknown") || 0) + 1);
  return [...map.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
}

function percentile(values: number[], p: number): number | null {
  if (values.length === 0) return null;
  const index = Math.min(values.length - 1, Math.max(0, Math.ceil(p * values.length) - 1));
  return Math.round(values[index] * 10) / 10;
}
