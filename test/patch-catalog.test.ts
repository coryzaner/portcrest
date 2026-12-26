import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { handle } from "../src/http.js";
import {
  PACKAGE_LIBRARY,
  catalogHostnames,
  catalogInstallCounts,
  validatePackageLibrary,
} from "../src/patch-catalog.js";
import { setPatchDownloadHooks } from "../src/patch-proxy.js";
import { memoryDemo, storeFor } from "../src/store.js";
import { Service, ServiceError } from "../src/service.js";

const admin = { label: "Admin", kind: "person" as const, memberId: "admin", stage: "preview" as const, role: "admin" as const };
const operator = { label: "Operator", kind: "person" as const, memberId: "op", stage: "preview" as const, role: "approver" as const };
const auditor = { label: "Auditor", kind: "person" as const, memberId: "auditor", stage: "preview" as const, role: "auditor" as const };
const requester = { label: "Requester", kind: "person" as const, memberId: "req", stage: "preview" as const, role: "requester" as const };

function sha256(bytes: Buffer | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function msiBytes(label: string): Buffer {
  return Buffer.concat([Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), Buffer.from(label)]);
}

function withCatalogEnv(dir: string) {
  const previous = {
    dir: process.env.PATCH_STORAGE_DIR,
    backend: process.env.PATCH_STORAGE_BACKEND,
    proxy: process.env.PATCH_UPSTREAM_PROXY_URL,
    token: process.env.PATCH_UPSTREAM_PROXY_TOKEN,
    stage: process.env.USBC_STAGE,
  };
  process.env.PATCH_STORAGE_DIR = dir;
  process.env.PATCH_PACKAGE_DIR = dir;
  process.env.PATCH_STORAGE_BACKEND = "local";
  process.env.USBC_STAGE = "preview";
  return () => {
    setPatchDownloadHooks(null);
    if (previous.dir === undefined) delete process.env.PATCH_STORAGE_DIR;
    else process.env.PATCH_STORAGE_DIR = previous.dir;
    if (previous.backend === undefined) delete process.env.PATCH_STORAGE_BACKEND;
    else process.env.PATCH_STORAGE_BACKEND = previous.backend;
    if (previous.proxy === undefined) delete process.env.PATCH_UPSTREAM_PROXY_URL;
    else process.env.PATCH_UPSTREAM_PROXY_URL = previous.proxy;
    if (previous.token === undefined) delete process.env.PATCH_UPSTREAM_PROXY_TOKEN;
    else process.env.PATCH_UPSTREAM_PROXY_TOKEN = previous.token;
    if (previous.stage === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous.stage;
  };
}

test("package library schema requires HTTPS vendor URLs, silent args, unique ids, and installer types", () => {
  const entries = validatePackageLibrary();
  assert.equal(entries.length >= 20 && entries.length <= 24, true);
  const ids = new Set(entries.map((entry) => entry.id));
  assert.equal(ids.size, entries.length);
  for (const entry of entries) {
    assert.equal(entry.downloadUrl.startsWith("https://"), true);
    assert.equal(entry.silentInstallArgs.length > 0, true);
    assert.equal(entry.installerType === "msi" || entry.installerType === "exe", true);
    assert.equal(entry.arch, "x64");
    assert.equal(["none", "if-required"].includes(entry.rebootBehavior), true);
  }
  for (const required of ["putty", "winscp", "chrome-enterprise", "firefox-esr", "edge-enterprise", "adobe-reader", "7zip", "notepadpp", "vlc", "git", "vscode", "zoom"]) {
    assert.equal(ids.has(required), true);
  }
  const hosts = catalogHostnames();
  assert.equal(hosts.includes("dl.google.com"), true);
  assert.equal(hosts.includes("download.mozilla.org"), true);
  assert.equal(hosts.includes("objects.githubusercontent.com"), true);
  assert.equal(hosts.includes("ardownload2.adobe.com"), true);
});

test("catalog detect names count installed endpoints from patch inventory", () => {
  const counts = catalogInstallCounts([
    { endpointId: "ep1", apps: [{ name: "Mozilla Firefox" }] },
    { endpointId: "ep2", apps: [{ name: "Google Chrome" }] },
  ], "Mozilla Firefox");
  assert.equal(counts.installed, 1);
  assert.equal(counts.missing, 1);
});

test("catalog import caches through the upstream proxy, writes atomically, and records SHA-256", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-catalog-"));
  const restore = withCatalogEnv(dir);
  const bytes = msiBytes("putty-catalog");
  const seen: string[] = [];
  setPatchDownloadHooks({
    lookup: async () => [{ address: "8.8.8.8" }],
    fetch: async (input) => {
      const url = String(input);
      seen.push(url);
      return new Response(bytes, { status: 200, headers: { "content-type": "application/x-msi", "content-length": String(bytes.length) } });
    },
  });
  process.env.PATCH_UPSTREAM_PROXY_URL = "https://patches.example.com";
  process.env.PATCH_UPSTREAM_PROXY_TOKEN = "proxy-token";
  try {
    const store = memoryDemo();
    const service = new Service(store);
    const saved = await service.importCatalogPackage("ten_lab", { catalogId: "putty" }, operator);
    assert.equal(saved.catalogId, "putty");
    assert.equal(saved.sha256, sha256(bytes));
    assert.equal(saved.size, bytes.length);
    assert.match(saved.storedName, /^[0-9a-f-]{36}\.msi$/);
    const onDisk = readFileSync(path.join(dir, saved.storedName));
    assert.equal(sha256(onDisk), saved.sha256);
    assert.equal(readdirSync(dir).some((name) => name.endsWith(".partial")), false);
    assert.equal(seen.some((url) => url.startsWith("https://patches.example.com/fetch?url=")), true);
    const library = service.packageLibrary("ten_lab").packages.find((row) => row.id === "putty");
    assert.equal(library?.cacheStatus, "cached");
    assert.equal(library?.cachedSha256, saved.sha256);
    const other = service.packageLibrary("ten_northwind").packages.find((row) => row.id === "putty");
    assert.equal(other?.cacheStatus, "missing");
    const custom = await service.uploadPatchPackage("ten_lab", { filename: "Setup.msi", bytes: Buffer.from("custom-msi"), silentArgs: ["/qn"] }, admin);
    assert.equal(custom.catalogId, undefined);
    assert.equal(store.listRecords("ten_lab", "patch-package").length, 2);
  } finally {
    restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog refresh replaces the cached binary and SHA-256", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-refresh-"));
  const restore = withCatalogEnv(dir);
  let payload = msiBytes("first");
  setPatchDownloadHooks({
    lookup: async () => [{ address: "8.8.8.8" }],
    fetch: async () => new Response(payload, { status: 200, headers: { "content-type": "application/x-msi" } }),
  });
  try {
    const store = memoryDemo();
    const service = new Service(store);
    const first = await service.importCatalogPackage("ten_lab", { catalogId: "7zip" }, admin);
    payload = msiBytes("second");
    const second = await service.importCatalogPackage("ten_lab", { catalogId: "7zip", refresh: true }, admin);
    assert.notEqual(second.sha256, first.sha256);
    assert.equal(second.sha256, sha256(payload));
    assert.equal(existsSync(path.join(dir, first.storedName)), false);
    assert.equal(readFileSync(path.join(dir, second.storedName)).equals(payload), true);
    assert.equal(service.patchPackages("ten_lab").filter((row) => row.catalogId === "7zip").length, 1);
  } finally {
    restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog import rejects non-catalog URLs, SSRF targets, auditors, and requesters", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  await assert.rejects(() => service.importCatalogPackage("ten_lab", { catalogId: "putty", url: "https://127.0.0.1/setup.msi" }, admin), /catalog id/i);
  await assert.rejects(() => service.importCatalogPackage("ten_lab", { catalogId: "not-a-real-package" }, admin), /catalog package/i);
  await assert.rejects(() => service.importCatalogPackage("ten_lab", { catalogId: "putty" }, auditor), /administrator|operator|role/i);
  await assert.rejects(() => service.importCatalogPackage("ten_lab", { catalogId: "putty" }, requester), /administrator|operator|role/i);
  await assert.rejects(() => service.cachePatchPackage("ten_lab", { url: "https://127.0.0.1/setup.msi", filename: "a.msi" }, admin), /not allowed/i);
});

test("catalog HTTP import rejects a free-form URL and isolates tenants", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-catalog-http-"));
  const restore = withCatalogEnv(dir);
  const bytes = msiBytes("http-putty");
  setPatchDownloadHooks({
    lookup: async () => [{ address: "8.8.8.8" }],
    fetch: async () => new Response(bytes, { status: 200, headers: { "content-type": "application/x-msi" } }),
  });
  try {
    const denied = await handle(new Request("http://127.0.0.1:3000/api/v1/patches/catalog/import", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab", catalogId: "putty", url: "https://evil.example/setup.msi" }),
    }));
    assert.equal(denied.status, 400);
    const imported = await handle(new Request("http://127.0.0.1:3000/api/v1/patches/catalog/import", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab", catalogId: "putty" }),
    }));
    assert.equal(imported.status, 200);
    const payload = await imported.json() as { package: { sha256: string; catalogId: string } };
    assert.equal(payload.package.catalogId, "putty");
    assert.equal(payload.package.sha256, sha256(bytes));
    const store = await storeFor("preview");
    const service = new Service(store);
    assert.equal(service.patchPackages("ten_northwind").some((row) => row.catalogId === "putty"), false);
    const ssrf = await handle(new Request("http://127.0.0.1:3000/api/v1/patches/catalog/import", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab", url: "https://169.254.169.254/latest/meta-data" }),
    }));
    assert.equal(ssrf.status, 400);
  } finally {
    restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cached catalog packages can be deployed as signed patch jobs", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-catalog-deploy-"));
  const restore = withCatalogEnv(dir);
  const bytes = msiBytes("deploy-vlc");
  setPatchDownloadHooks({
    lookup: async () => [{ address: "8.8.8.8" }],
    fetch: async () => new Response(bytes, { status: 200 }),
  });
  try {
    const store = memoryDemo();
    const service = new Service(store);
    await service.importCatalogPackage("ten_lab", { catalogId: "vlc" }, operator);
    const job = await service.deployCatalogPackage("ten_lab", { catalogId: "vlc", target: { kind: "all" } }, operator);
    assert.equal(job.kind, "package");
    const win = store.getEndpoint("ep_lab_win");
    assert.ok(win);
    const pending = service.pendingPatchJobs(win).find((item) => item.jobId === job.id);
    assert.ok(pending);
    assert.equal(typeof pending.signed, "string");
    assert.equal(typeof pending.signature, "string");
    await assert.rejects(() => service.deployCatalogPackage("ten_lab", { catalogId: "vlc" }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  } finally {
    restore();
    rmSync(dir, { recursive: true, force: true });
  }
});
