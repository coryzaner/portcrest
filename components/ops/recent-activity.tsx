"use client";

import { useMemo, useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";

export type ActivityRow = {
  hash: string;
  type: string;
  decision: string;
  detail: string;
  deviceName: string;
  className: string;
  recordedAt: string;
  vendorId?: string;
  productId?: string;
  policyName?: string;
  ruleName?: string;
  repeatCount?: number;
};

function friendlyDetail(detail: string): string {
  const text = detail.trim();
  if (!text.startsWith("{")) return text;
  try {
    const finding = JSON.parse(text) as { detector?: string; rule?: string; masked?: string };
    if (finding.detector === "magic-byte") return "File type does not match the extension";
    if (finding.detector === "authenticode") return "Unsigned or invalid Windows signature";
    if (finding.rule) return finding.rule;
    if (finding.masked) return finding.masked;
  } catch {
    return text;
  }
  return text;
}

function noisy(row: ActivityRow): boolean {
  const klass = (row.className || "").toLowerCase();
  return row.decision === "allow" && (klass === "hid" || klass === "keyboard" || klass === "bluetooth");
}

function localStamp(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

function relative(value: string): string {
  const delta = Date.now() - Date.parse(value);
  if (!Number.isFinite(delta)) return "";
  const minutes = Math.round(delta / 60000);
  if (Math.abs(minutes) < 1) return "just now";
  if (Math.abs(minutes) < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (Math.abs(hours) < 48) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function RecentActivity({ rows }: { rows: ActivityRow[] }) {
  const [showAll, setShowAll] = useState(false);
  const visible = useMemo(() => showAll ? rows : rows.filter((row) => !noisy(row)), [rows, showAll]);
  return (
    <div className="stack">
      <div className="spread">
        <p className="note">{showAll ? "Showing every recent event." : "Hiding routine HID and Bluetooth allows."}</p>
        <Button type="button" variant="outline" size="sm" onClick={() => setShowAll((value) => !value)}>{showAll ? "Hide noisy allows" : "Show all"}</Button>
      </div>
      {visible.length === 0 ? <p className="note">Nothing to show for this filter.</p> : (
        <ul className="space-y-2 p-0 m-0 list-none">
          {visible.map((row) => (
            <li key={row.hash} className="flex flex-wrap items-start justify-between gap-2 border-b border-border pb-2">
              <div className="min-w-0">
                <div className="row">
                  <Badge variant={row.decision === "block" ? "destructive" : row.decision === "allow" ? "default" : "warning"}>{row.decision || row.type}</Badge>
                  <strong className="text-sm">{row.deviceName || row.type}</strong>
                  {(row.repeatCount || 1) > 1 ? <Badge variant="secondary">×{row.repeatCount}</Badge> : null}
                </div>
                <p className="note">{[row.vendorId, row.productId].filter(Boolean).join(":")} {row.policyName || row.ruleName ? `· ${[row.policyName, row.ruleName].filter(Boolean).join(" · ")}` : ""}</p>
                <p className="note">{(() => { const detail = friendlyDetail(row.detail); return detail.length > 140 ? `${detail.slice(0, 140)}…` : detail; })()}</p>
              </div>
              <time className="note whitespace-nowrap" dateTime={row.recordedAt} title={localStamp(row.recordedAt)}>{relative(row.recordedAt)}</time>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
