"use client";

import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const tooltipStyle = { background: "#121f32", border: "1px solid #70839e", borderRadius: 6, color: "#edf3fc", fontSize: 12 };

export function BlockedTrendChart({ rows }: { rows: { day: string; count: number }[] }) {
  const data = rows.map((row) => ({ ...row, label: row.day.slice(5) }));
  return (
    <div className="h-56 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid stroke="#354660" vertical={false} />
          <XAxis dataKey="label" tick={{ fill: "#b8c7da", fontSize: 11 }} interval={Math.max(0, Math.ceil(data.length / 6) - 1)} />
          <YAxis allowDecimals={false} width={28} tick={{ fill: "#b8c7da", fontSize: 11 }} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="count" name="Blocked" fill="#ef9a90" radius={[2, 2, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

const AGE: Record<string, string> = { "0-30": "0–30 days", "31-90": "31–90 days", "over-90": "Over 90 days", "no-expiry": "No expiry" };

export function ExceptionAgeChart({ rows }: { rows: { bucket: string; count: number }[] }) {
  const data = rows.map((row) => ({ ...row, label: AGE[row.bucket] || row.bucket }));
  return (
    <div className="h-56 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 8, left: 8, bottom: 0 }}>
          <CartesianGrid stroke="#354660" horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={{ fill: "#b8c7da", fontSize: 11 }} />
          <YAxis type="category" dataKey="label" width={88} tick={{ fill: "#b8c7da", fontSize: 11 }} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="count" name="Exceptions" fill="#e4be68" radius={[0, 2, 2, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function JitRatioChart({ jit, standing }: { jit: number; standing: number }) {
  if (jit + standing === 0) return <p className="text-sm text-muted-foreground">No JIT requests or standing exceptions in this range.</p>;
  const data = [
    { name: "JIT requests", value: jit },
    { name: "Standing exceptions", value: standing },
  ];
  return (
    <div className="h-56 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie data={data} dataKey="value" nameKey="name" innerRadius={48} outerRadius={72} stroke="#091321">
            <Cell fill="#e4be68" />
            <Cell fill="#70839e" />
          </Pie>
          <Legend wrapperStyle={{ color: "#edf3fc", fontSize: 12 }} />
          <Tooltip contentStyle={tooltipStyle} />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TopDevicesChart({ rows }: { rows: { label: string; value: number }[] }) {
  if (rows.length === 0) return <p className="text-sm text-muted-foreground">No device activity in this window.</p>;
  return (
    <div className="h-64 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} layout="vertical" margin={{ top: 8, right: 8, left: 8, bottom: 0 }}>
          <CartesianGrid stroke="#354660" horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={{ fill: "#b8c7da", fontSize: 11 }} />
          <YAxis type="category" dataKey="label" width={88} tick={{ fill: "#b8c7da", fontSize: 11 }} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="value" name="Activity" fill="#77c5bb" radius={[0, 2, 2, 0]} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function RankChart({ rows, name }: { rows: { key: string; count: number }[]; name: string }) {
  const data = rows.slice(0, 6).map((row) => ({ ...row, label: row.key.length > 22 ? `${row.key.slice(0, 21)}…` : row.key }));
  if (data.length === 0) return <p className="text-sm text-muted-foreground">None in this range.</p>;
  return (
    <div className="h-56 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 8, left: 8, bottom: 0 }}>
          <CartesianGrid stroke="#354660" horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={{ fill: "#b8c7da", fontSize: 11 }} />
          <YAxis type="category" dataKey="label" width={110} tick={{ fill: "#b8c7da", fontSize: 11 }} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="count" name={name} fill="#e4be68" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
