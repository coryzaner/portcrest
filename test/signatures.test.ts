import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstatSync, mkdtempSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { handle, readRequestBytes } from "../src/http.js";
import { sha256 } from "../src/ids.js";
import { sealSession } from "../src/session.js";
import {
  bundlePath, clamavUserAgent, downloadSignature, freshclamBinary, isBlockedAddress, officialSignatureUrl, safeFileName, sha256Buffer, signatureBoard, signatureRoot, simulatedBundle, validateSignatureUrl, writeBundleFile,
  type SignatureRecord,
} from "../src/signatures.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo, storeFor, type Endpoint } from "../src/store.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };
const auditor = { ...actor, role: "auditor" as const, label: "Auditor" };

test("ClamAV downloads send a ClamAV User-Agent and report the upstream HTTP status", async () => {
  assert.match(clamavUserAgent(), /^ClamAV\//);
  let seen = "";
  await assert.rejects(() => downloadSignature("https://database.clamav.net/daily.cvd", {
    transport: {
      lookup: async () => [{ address: "203.0.113.10" }],
      fetch: async (_url, init) => {
        seen = String((init.headers as Record<string, string> | undefined)?.["user-agent"] || (init.headers as Headers | undefined)?.get?.("user-agent") || "");
        return new Response("blocked", { status: 403 });
      },
    },
  }), (error: unknown) => error instanceof Error && /HTTP 403/.test(error.message) && /User-Agent|ClamAV|freshclam/i.test(error.message));
  assert.match(seen, /^ClamAV\//);
});

test("missing freshclam is not treated as an installed fallback", () => {
  assert.equal(freshclamBinary({ PATH: "/no/such/bin", USBC_FRESHCLAM: "" }), "");
});

test("online signature records stay visible after an official sync", async () => {
  const service = new Service(memoryDemo());
  const saved = await service.syncSignaturesOnline("ten_lab", { engine: "clamav" }, actor);
  assert.equal(saved.source, "online");
  assert.equal(service.signatureView("ten_lab").history.some((row) => row.id === saved.id && row.source === "online"), true);
});

test("online sync uses the official ClamAV URL and still rejects unsafe mirrors", async () => {
  assert.equal(officialSignatureUrl("clamav"), "https://database.clamav.net/daily.cvd");
  assert.equal(validateSignatureUrl(officialSignatureUrl("clamav")).hostname, "database.clamav.net");
  const service = new Service(memoryDemo());
  const saved = await service.syncSignaturesOnline("ten_lab", { engine: "clamav" }, actor);
  assert.equal(saved.engine, "clamav");
  assert.equal(saved.source, "online");
  await assert.rejects(() => service.syncSignaturesOnline("ten_lab", { engine: "yara" }, actor), (error: unknown) => error instanceof ServiceError && error.status === 400);
  const settings = service.saveSignatureSettings("ten_lab", { autoSync: true }, actor);
  assert.equal(settings.autoSync, true);
  assert.equal(service.signatureView("ten_lab").settings.autoSync, true);
});

test("signature URLs reject loopback, link-local, metadata, and odd schemes", () => {
  assert.equal(validateSignatureUrl("https://mirror.example/clamav/daily.cvd").hostname, "mirror.example");
  assert.equal(isBlockedAddress("10.1.1.8"), false);
  for (const raw of [
    "http://mirror.example/daily.cvd",
    "file:///tmp/daily.cvd",
    "gopher://mirror.example/daily.cvd",
    "https://127.0.0.1/daily.cvd",
    "https://localhost/daily.cvd",
    "https://169.254.169.254/latest/meta-data",
    "https://169.254.1.1/daily.cvd",
    "https://[::1]/daily.cvd",
    "https://metadata.google.internal/daily.cvd",
    "https://user:secret@mirror.example/daily.cvd",
  ]) {
    assert.throws(() => validateSignatureUrl(raw), (error: unknown) => error instanceof Error);
  }
  assert.equal(validateSignatureUrl("http://10.1.1.8/daily.cvd", { allowHttp: true }).protocol, "http:");
  assert.equal(isBlockedAddress("10.1.1.8"), false);
  assert.equal(isBlockedAddress("192.0.2.10"), false);
  assert.equal(isBlockedAddress("172.16.4.4"), false);
  for (const raw of [
    "https://[::ffff:127.0.0.1]/daily.cvd",
    "https://[::ffff:169.254.169.254]/daily.cvd",
    "https://[::ffff:7f00:1]/daily.cvd",
    "https://[::ffff:a9fe:a9fe]/daily.cvd",
    "https://[64:ff9b::a9fe:a9fe]/daily.cvd",
    "https://[64:ff9b::7f00:1]/daily.cvd",
    "https://[2002:a9fe:a9fe::]/daily.cvd",
    "https://[2002:7f00:1::]/daily.cvd",
    "https://[fd00:ec2::254]/daily.cvd",
    "https://[ff02::1]/daily.cvd",
    "https://[::]/daily.cvd",
    "https://168.63.129.16/daily.cvd",
    "https://100.100.100.200/daily.cvd",
  ]) {
    assert.throws(() => validateSignatureUrl(raw), (error: unknown) => error instanceof Error, raw);
    assert.equal(isBlockedAddress(new URL(raw).hostname), true, raw);
  }
  assert.throws(() => safeFileName("../../etc/passwd"), (error: unknown) => error instanceof Error);
  assert.throws(() => bundlePath("/tmp/usbcontrol-signatures", "../ten", "sig_lab_daily"), (error: unknown) => error instanceof Error);
  assert.throws(() => bundlePath("/tmp/usbcontrol-signatures", "ten_lab", "../sig"), (error: unknown) => error instanceof Error);
});

test("a resolved metadata address is refused before the download", async () => {
  let fetched = 0;
  await assert.rejects(() => downloadSignature("https://mirror.example/daily.cvd", {
    transport: {
      lookup: async () => [{ address: "169.254.169.254" }],
      fetch: async () => { fetched += 1; return new Response("no"); },
    },
  }), (error: unknown) => error instanceof Error && /not allowed/.test(error.message));
  assert.equal(fetched, 0);

  let hops = 0;
  await assert.rejects(() => downloadSignature("https://mirror.example/daily.cvd", {
    transport: {
      lookup: async () => [{ address: "203.0.113.10" }],
      fetch: async () => {
        hops += 1;
        return new Response(null, { status: 302, headers: { location: "https://169.254.169.254/daily.cvd" } });
      },
    },
  }), (error: unknown) => error instanceof Error && /not allowed/.test(error.message));
  assert.equal(hops, 1);
  for (const location of ["https://[::ffff:127.0.0.1]/daily.cvd", "https://[::ffff:169.254.169.254]/daily.cvd", "https://[64:ff9b::a9fe:a9fe]/daily.cvd", "https://[2002:a9fe:a9fe::]/daily.cvd", "https://[fd00:ec2::254]/daily.cvd", "https://168.63.129.16/daily.cvd", "https://100.100.100.200/daily.cvd"]) {
    let redirected = 0;
    await assert.rejects(() => downloadSignature("https://mirror.example/daily.cvd", {
      transport: {
        lookup: async () => [{ address: "203.0.113.10" }],
        fetch: async () => {
          redirected += 1;
          return new Response(null, { status: 302, headers: { location } });
        },
      },
    }), (error: unknown) => error instanceof Error);
    assert.equal(redirected, 1, location);
  }
});

test("the download pins the verified address instead of resolving again", async () => {
  let lookups = 0;
  const bytes = await downloadSignature("https://mirror.example/daily.cvd", {
    transport: {
      lookup: async () => {
        lookups += 1;
        return [{ address: "203.0.113.10" }, { address: "203.0.113.11" }];
      },
      fetch: async (_url, init) => {
        const pinned = await new Promise<{ address: string; family: number }[]>((resolve, reject) => {
          init.dispatcher?.pinnedLookup("169.254.169.254", { all: true }, (error, address) => {
            if (error || !Array.isArray(address)) reject(error || new Error("lookup was not pinned"));
            else resolve(address as { address: string; family: number }[]);
          });
        });
        assert.deepEqual(pinned.map((item) => item.address), ["203.0.113.10", "203.0.113.11"]);
        assert.equal(lookups, 1);
        return new Response("pinned-bundle");
      },
    },
  });
  assert.equal(bytes.toString(), "pinned-bundle");
  assert.equal(lookups, 1);
});

test("a symlink in the signature store is rejected and the default root is not the temp directory", () => {
  const root = signatureRoot({});
  assert.equal(root.includes(`${path.sep}data${path.sep}signatures`), true);
  assert.equal(path.resolve(root), path.resolve(process.cwd(), "data", "signatures"));
  const dir = mkdtempSync(path.join(tmpdir(), "usbc-sig-"));
  const outside = mkdtempSync(path.join(tmpdir(), "usbc-out-"));
  const linkRoot = path.join(dir, "linked-root");
  symlinkSync(outside, linkRoot);
  const previous = process.env.USBC_SIGNATURE_STORE;
  process.env.USBC_SIGNATURE_STORE = linkRoot;
  try {
    assert.throws(() => writeBundleFile("ten_lab", "sig_link", Buffer.from("no")), (error: unknown) => error instanceof Error);
  } finally {
    if (previous === undefined) delete process.env.USBC_SIGNATURE_STORE;
    else process.env.USBC_SIGNATURE_STORE = previous;
  }
  const store = mkdtempSync(path.join(tmpdir(), "usbc-store-"));
  mkdirSync(path.join(store, "ten_lab"));
  const planted = path.join(store, "ten_lab", "sig_evil.bin");
  writeFileSync(path.join(outside, "secret"), "secret");
  symlinkSync(path.join(outside, "secret"), planted);
  process.env.USBC_SIGNATURE_STORE = store;
  try {
    assert.throws(() => writeBundleFile("ten_lab", "sig_evil", Buffer.from("bundle")), (error: unknown) => error instanceof Error);
    assert.equal(lstatSync(planted).isSymbolicLink(), true);
  } finally {
    if (previous === undefined) delete process.env.USBC_SIGNATURE_STORE;
    else process.env.USBC_SIGNATURE_STORE = previous;
  }
});

test("signature sync state is counted per engine and uploads stop at the size cap", async () => {
  const clam = record("clam", "clamav", "a".repeat(64));
  const yara = record("yara", "yara", "b".repeat(64));
  const endpoints = [
    { revokedAt: "", intune: "compliant", appliedSignatureSha256: clam.sha256, appliedYaraSha256: yara.sha256 },
    { revokedAt: "", intune: "compliant", appliedSignatureSha256: clam.sha256, appliedYaraSha256: "c".repeat(64) },
  ] as Endpoint[];
  const board = signatureBoard([clam, yara], endpoints);
  assert.equal(board.synced, 1);
  assert.equal(board.stale, 1);
  assert.equal(board.engines.clamav.synced, 2);
  assert.equal(board.engines.yara.synced, 1);
  let reads = 0;
  const stream = new ReadableStream({
    pull(controller) {
      reads += 1;
      controller.enqueue(new Uint8Array(40));
      if (reads > 1) controller.close();
    },
  });
  const request = new Request("https://console.example/api/v1/av/signatures/upload", { method: "POST", body: stream, duplex: "half" });
  await assert.rejects(() => readRequestBytes(request, 50), (error: unknown) => error instanceof Error && /too large/.test(error.message));
  assert.equal(reads, 2);
});

function record(id: string, engine: "clamav" | "yara", sha256: string): SignatureRecord {
  return {
    id, tenantId: "ten_lab", engine, version: id, publishedAt: "2026-12-18T00:00:00.000Z", importedAt: "2026-12-18T00:00:00.000Z",
    importedBy: "Lab", source: "upload", sha256, sizeBytes: 4, active: true, fileName: engine === "yara" ? "rules.yar" : "daily.cvd",
  };
}

test("demo organizations simulate a fetch and auditors cannot write", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const view = service.signatureView("ten_lab");
  assert.equal(view.active?.version, "daily-27651");
  assert.equal(view.synced, 1);
  assert.equal(view.stale, 1);
  assert.equal(store.listRecords("ten_northwind", "av-signature").length, 0);
  let fetched = 0;
  const saved = await service.fetchSignature("ten_lab", { url: "https://mirror.example/clamav/daily.cvd", engine: "clamav" }, actor, {
    lookup: async () => { throw new Error("lookup should not run"); },
    fetch: async () => { fetched += 1; throw new Error("socket opened"); },
  });
  assert.equal(fetched, 0);
  assert.equal(saved.sha256, sha256Buffer(simulatedBundle("https://mirror.example/clamav/daily.cvd", "clamav")));
  assert.equal(saved.active, true);
  assert.equal(store.listEvents("ten_lab").some((event) => event.type === "av.signature.fetched"), true);
  await assert.rejects(() => service.fetchSignature("ten_lab", { url: "https://mirror.example/clamav/daily.cvd", sha256: "ab".repeat(32) }, actor), (error: unknown) => error instanceof ServiceError && error.status === 400);
  const bytes = Buffer.from("uploaded-cvd");
  assert.throws(() => service.importSignature("ten_lab", { filename: "extra.cvd", bytes, sha256: "ab".repeat(32) }, actor), (error: unknown) => error instanceof ServiceError && error.status === 400);
  assert.throws(() => service.importSignature("ten_lab", { filename: "extra.cvd", bytes }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  await assert.rejects(() => service.fetchSignature("ten_lab", { url: "https://mirror.example/daily.cvd" }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.throws(() => service.deleteSignature("ten_lab", saved.id, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  const uploaded = service.importSignature("ten_lab", { filename: "extra.cvd", bytes, sha256: sha256Buffer(bytes) }, actor);
  assert.equal(uploaded.source, "upload");
  assert.equal(store.listEvents("ten_lab").some((event) => event.type === "av.signature.uploaded"), true);
  assert.throws(() => store.putRecord({ id: saved.id, tenantId: "ten_northwind", kind: "av-signature", json: { user: "replaced" } }), (error: unknown) => error instanceof Error && error.message.includes("another organization"));
  assert.throws(() => service.activateSignature("ten_northwind", "sig_lab_daily", actor), (error: unknown) => error instanceof ServiceError && error.status === 404);
  assert.throws(() => service.deleteSignature("ten_northwind", saved.id, actor), (error: unknown) => error instanceof ServiceError && error.status === 404);
  assert.equal(store.listRecords("ten_lab", "av-signature").some((row) => row.id === saved.id), true);
  const lab = store.getEndpoint("ep_lab_linux");
  const other = store.getEndpoint("ep_nw_fin");
  assert.ok(lab && other);
  const active = service.agentSignature(lab, "active");
  assert.equal(active.record.tenantId, "ten_lab");
  assert.equal(sha256Buffer(active.bytes), active.record.sha256);
  assert.throws(() => service.agentSignature(other, active.record.id), (error: unknown) => error instanceof ServiceError && error.status === 404);
  const policy = service.agentPolicy(lab);
  assert.equal(policy.signatures?.sha256, active.record.sha256);
  assert.match(policy.signatures?.path || "", /^\/api\/v1\/agent\/signatures\//);
  assert.equal(policy.signed.includes(policy.signatures?.sha256 || "missing"), true);
});

test("online signature sync is available to an admin and still refuses an auditor", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_sig_sync_admin", tenantId: "ten_lab", memberId: "oid-sig-admin", role: "admin" });
    store.insertMembership({ id: "mem_sig_sync_auditor", tenantId: "ten_lab", memberId: "oid-sig-auditor2", role: "auditor" });
    const auditorCookie = sealSession({ oid: "oid-sig-auditor2", name: "Auditor", email: "auditor@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
    const denied = await handle(new Request("https://console.example/api/v1/av/signatures/sync", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${auditorCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", engine: "clamav" }),
    }));
    assert.equal(denied.status, 403);
    const adminCookie = sealSession({ oid: "oid-sig-admin", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const synced = await handle(new Request("https://console.example/api/v1/av/signatures/sync", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${adminCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", engine: "clamav" }),
    }));
    assert.equal(synced.status, 200);
    const body = await synced.json() as { signature?: { source?: string; engine?: string } };
    assert.equal(body.signature?.source, "online");
    assert.equal(body.signature?.engine, "clamav");
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});

test("the console refuses auditor writes and the gateway only serves the agent tenant", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const store = await storeFor("preview");
    if (!store.membership("ten_lab", "oid-sig-auditor")) {
      store.insertMembership({ id: "mem_sig_auditor", tenantId: "ten_lab", memberId: "oid-sig-auditor", role: "auditor" });
    }
    const cookie = sealSession({ oid: "oid-sig-auditor", name: "Auditor", email: "auditor@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
    const denied = await handle(new Request("https://console.example/api/v1/av/signatures/fetch", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${cookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", url: "https://mirror.example/clamav/daily.cvd" }),
    }));
    assert.equal(denied.status, 403);
    const bytes = Buffer.from("gateway-cvd");
    const uploaded = await handle(new Request("https://console.example/api/v1/av/signatures/upload", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${cookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", filename: "gateway.cvd", contentBase64: bytes.toString("base64"), sha256: sha256Buffer(bytes) }),
    }));
    assert.equal(uploaded.status, 403);

    const token = "agent-token-sig";
    const fingerprint = "ab".repeat(32);
    const otherFingerprint = "cd".repeat(32);
    const base = store.getEndpoint("ep_lab_linux");
    assert.ok(base);
    remember(store, { ...base, id: "ep_sig_lab", hostname: "sig-lab", certFingerprint: fingerprint, tokenHash: sha256(token), tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString() });
    const north = store.getEndpoint("ep_nw_fin");
    assert.ok(north);
    remember(store, { ...north, id: "ep_sig_nw", hostname: "sig-nw", certFingerprint: otherFingerprint, tokenHash: sha256("other-token"), tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString() });
    const adminCookie = sealSession({ oid: "user:dev", name: "Dev Viewer", email: "dev@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    process.env.USBC_AUTH = "entra";
    const okUpload = await handle(new Request("https://console.example/api/v1/av/signatures/upload", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${adminCookie}; usbc_tenant=ten_lab` },
      body: JSON.stringify({ tenantId: "ten_lab", filename: "gateway.cvd", contentBase64: bytes.toString("base64"), sha256: sha256Buffer(bytes) }),
    }));
    assert.equal(okUpload.status, 200);
    const saved = await okUpload.json() as { signature: { id: string; sha256: string } };
    const download = await handle(new Request("https://127.0.0.1:8443/api/v1/agent/signatures/active", { headers: { authorization: `Bearer ${token}` } }), { clientCertFingerprint: fingerprint });
    assert.equal(download.status, 200);
    assert.equal(download.headers.get("x-usbc-sha256"), saved.signature.sha256);
    assert.equal(Buffer.from(await download.arrayBuffer()).equals(bytes), true);
    const foreign = await handle(new Request(`https://127.0.0.1:8443/api/v1/agent/signatures/${saved.signature.id}`, { headers: { authorization: "Bearer other-token" } }), { clientCertFingerprint: otherFingerprint });
    assert.equal(foreign.status, 404);
    const gateway = await handle(new Request("https://127.0.0.1:8443/gateway/v1/signatures/active", { headers: { authorization: `Bearer ${token}` } }), { clientCertFingerprint: fingerprint });
    assert.equal(gateway.status, 200);
    assert.equal(createHash("sha256").update(Buffer.from(await gateway.arrayBuffer())).digest("hex"), saved.signature.sha256);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH;
    else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID;
    else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});

function remember(store: Awaited<ReturnType<typeof storeFor>>, endpoint: Endpoint) {
  if (store.getEndpoint(endpoint.id)) store.updateEndpoint(endpoint);
  else store.insertEndpoint(endpoint);
}
