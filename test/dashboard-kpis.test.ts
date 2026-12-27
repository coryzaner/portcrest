import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("dashboard KPI cards link to the matching console pages", () => {
  const source = readFileSync(new URL("../components/ops/dashboard-kpis.tsx", import.meta.url), "utf8");
  assert.match(source, /href="\/endpoints"/);
  assert.match(source, /href="\/endpoints\?status=behind"/);
  assert.match(source, /href="\/approvals"/);
  assert.match(source, /href="\/access"/);
  assert.match(source, /Active endpoints/);
  assert.match(source, /Agents behind/);
  assert.match(source, /Pending JIT grants/);
  assert.match(source, /Active JIT grants/);
  assert.match(source, /stat-link/);
});

test("dashboard blocked attempts card opens investigations", () => {
  const source = readFileSync(new URL("../app/page.tsx", import.meta.url), "utf8");
  assert.match(source, /href="\/investigations"/);
  assert.match(source, /Blocked attempts/);
  assert.match(source, /DashboardKpis/);
});
