"use client";

import { Bar, BarChart, CartesianGrid, Cell, LabelList, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const tooltipStyle = { background: "#13161C", border: "1px solid #222732", borderRadius: 6, color: "#F3F4F6", fontSize: 12 };
const tick = { fill: "#9CA3AF", fontSize: 11 };

export function BlockedTrendChart({ rows }: { rows: { day: string; count: number }[] }) {
  const data = rows.map((row) => ({ ...row, label: row.day.slice(5) }));
  if (data.every((row) => row.count === 0)) return <p className="text-sm text-muted-foreground">No blocked attempts in this range.</p>;
  return (
    <div className="h-56 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 16, right: 12, left: 8, bottom: 4 }}>
          <CartesianGrid stroke="#222732" vertical={false} />
          <XAxis dataKey="label" tick={tick} interval={Math.max(0, Math.ceil(data.length / 6) - 1)} />
          <YAxis allowDecimals={false} width={48} tick={tick} />
          <Tooltip contentStyle={tooltipStyle} />
          <Legend wrapperStyle={{ color: "#F3F4F6", fontSize: 12 }} />
          <Bar dataKey="count" name="Blocks" fill="#E06D49" radius={[2, 2, 0, 0]}>
            <LabelList dataKey="count" position="top" fill="#F3F4F6" fontSize={10} formatter={(value: number) => value ? value : ""} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

const AGE: Record<string, string> = { "0-30": "0–30 days", "31-90": "31–90 days", "over-90": "Over 90 days", "no-expiry": "No expiry" };

export function ExceptionAgeChart({ rows }: { rows: { bucket: string; count: number }[] }) {
  const data = rows.map((row) => ({ ...row, label: AGE[row.bucket] || row.bucket }));
  if (data.every((row) => row.count === 0)) return <p className="text-sm text-muted-foreground">No standing exceptions in this range.</p>;
  return (
    <div className="h-56 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 28, left: 8, bottom: 0 }}>
          <CartesianGrid stroke="#222732" horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={tick} />
          <YAxis type="category" dataKey="label" width={108} tick={tick} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="count" name="Exceptions" fill="#E5B84B" radius={[0, 2, 2, 0]}>
            <LabelList dataKey="count" position="right" fill="#F3F4F6" fontSize={10} />
          </Bar>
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
          <Pie data={data} dataKey="value" nameKey="name" innerRadius={48} outerRadius={72} stroke="#0B0D11">
            <Cell fill="#E5B84B" />
            <Cell fill="#9CA3AF" />
          </Pie>
          <Legend wrapperStyle={{ color: "#F3F4F6", fontSize: 12 }} />
          <Tooltip contentStyle={tooltipStyle} />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TopDevicesChart({ rows }: { rows: { label: string; mounts: number; blocks: number }[] }) {
  if (rows.length === 0) return <p className="text-sm text-muted-foreground">No device activity in this window.</p>;
  return (
    <div className="h-80 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} layout="vertical" margin={{ top: 8, right: 28, left: 8, bottom: 0 }}>
          <CartesianGrid stroke="#222732" horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={tick} />
          <YAxis type="category" dataKey="label" width={168} interval={0} tick={tick} />
          <Tooltip contentStyle={tooltipStyle} />
          <Legend wrapperStyle={{ color: "#F3F4F6", fontSize: 12 }} />
          <Bar dataKey="mounts" name="Mounts / Allows" stackId="usage" fill="#E5B84B" radius={[0, 0, 0, 0]} isAnimationActive={false} />
          <Bar dataKey="blocks" name="Blocks" stackId="usage" fill="#E06D49" radius={[0, 2, 2, 0]} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function RankChart({ rows, name }: { rows: { key: string; count: number }[]; name: string }) {
  const data = rows.slice(0, 6).map((row) => ({ ...row, label: row.key.length > 22 ? `${row.key.slice(0, 21)}…` : row.key }));
  if (data.length === 0) return <p className="text-sm text-muted-foreground">None in this range.</p>;
  const fill = name.toLowerCase().includes("block") ? "#E06D49" : "#E5B84B";
  return (
    <div className="h-56 w-full min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 28, left: 8, bottom: 0 }}>
          <CartesianGrid stroke="#222732" horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={tick} />
          <YAxis type="category" dataKey="label" width={120} tick={tick} />
          <Tooltip contentStyle={tooltipStyle} />
          <Bar dataKey="count" name={name} fill={fill}>
            <LabelList dataKey="count" position="right" fill="#F3F4F6" fontSize={10} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
