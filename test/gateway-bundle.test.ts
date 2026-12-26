import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import https from "node:https";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

const httpPort = 18787;
const agentPort = 18443;

test("the built gateway bundle starts without a dynamic require error", async () => {
  execFileSync("npm", ["run", "build:gateway"], { cwd: process.cwd(), stdio: "pipe" });
  const tlsDir = mkdtempSync(path.join(tmpdir(), "usbc-gateway-"));
  const child = spawn(process.execPath, ["dist/gateway.mjs"], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      USBC_TLS_DIR: tlsDir,
      USBC_HTTP_PORT: String(httpPort),
      USBC_ENROLL_PORT: "18444",
      USBC_AGENT_PORT: String(agentPort),
      USBC_BIND: "127.0.0.1",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  child.stdout.on("data", (chunk) => { log += String(chunk); });
  child.stderr.on("data", (chunk) => { log += String(chunk); });
  try {
    const health = await waitFor(async () => {
      if (child.exitCode !== null) throw new Error(log || "gateway exited");
      const response = await fetch(`http://127.0.0.1:${httpPort}/api/health`);
      if (!response.ok) throw new Error(`health ${response.status}`);
      return response.json() as Promise<{ ok?: boolean; product?: string; version?: string }>;
    });
    assert.equal(health.ok, true);
    assert.equal(health.product, "USB Control");
    assert.equal(health.version, "2612.10");
    assert.equal(log.includes("Dynamic require"), false);
    assert.equal(log.includes("ERR_MODULE_NOT_FOUND"), false);
    const tlsStatus = await waitFor(() => tlsHealth(agentPort));
    assert.equal(tlsStatus, 200);
  } finally {
    child.kill("SIGTERM");
  }
});

async function waitFor<T>(check: () => Promise<T>): Promise<T> {
  let last: unknown;
  for (let attempt = 0; attempt < 40; attempt += 1) {
    try {
      return await check();
    } catch (error) {
      last = error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw last instanceof Error ? last : new Error("gateway did not become ready");
}

function tlsHealth(port: number): Promise<number> {
  return new Promise((resolve, reject) => {
    const request = https.get({ host: "127.0.0.1", port, path: "/api/health", rejectUnauthorized: false }, (response) => {
      response.resume();
      resolve(response.statusCode || 0);
    });
    request.on("error", reject);
  });
}
