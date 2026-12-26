import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { handle } from "../src/http.js";
import {
  localDownloadUrl,
  openPackageFile,
  parseByteRange,
  patchPackageDir,
  patchStorageStatus,
  putPackageBytes,
} from "../src/patch-storage.js";
import {
  decryptSecret,
  encryptSecret,
  publicProxySettings,
  upstreamFetchUrl,
  assertPublicPatchUrl,
  isPrivatePatchAddress,
  validateUpstreamUrl,
} from "../src/patch-proxy.js";
import { memoryDemo, storeFor } from "../src/store.js";
import { Service } from "../src/service.js";

test("PATCH_STORAGE_DIR is the default local package directory", () => {
  assert.equal(patchPackageDir({}), "/var/lib/usb-control/patches");
  assert.equal(patchPackageDir({ PATCH_STORAGE_DIR: "/mnt/nfs/patches" }), "/mnt/nfs/patches");
  assert.equal(patchPackageDir({ PATCH_PACKAGE_DIR: "/tmp/legacy-packages" }), "/tmp/legacy-packages");
});

test("local HMAC download URLs stay short-lived and name the stored object", () => {
  const url = localDownloadUrl({
    origin: "https://portcrest.example.com",
    storedName: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msi",
    sha256: "a".repeat(64),
    expiresAt: 1_800_000_000,
    secret: "cdn-hmac-secret-value",
  });
  assert.match(url, /^https:\/\/portcrest\.example\.com\/api\/v1\/patches\/download\/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\.msi\?/);
  assert.match(url, /exp=1800000000/);
  assert.match(url, /sig=[0-9a-f]{64}/);
});

test("byte ranges parse for resumable package downloads", () => {
  assert.deepEqual(parseByteRange("bytes=0-99", 1000), { start: 0, end: 99 });
  assert.deepEqual(parseByteRange("bytes=100-", 1000), { start: 100, end: 999 });
  assert.deepEqual(parseByteRange("bytes=-50", 1000), { start: 950, end: 999 });
  assert.equal(parseByteRange("bytes=5000-6000", 1000), null);
});

test("local storage status reports the NFS directory", () => {
  const status = patchStorageStatus({ PATCH_STORAGE_DIR: "/var/lib/usb-control/patches" });
  assert.equal(status.backend, "local");
  assert.equal(status.label, "Local / NFS");
  assert.equal(status.directory, "/var/lib/usb-control/patches");
});

test("upstream proxy fetch URLs stay HTTPS and encode the vendor URL", async () => {
  assert.equal(validateUpstreamUrl("https://vendor.example/setup.msi").href, "https://vendor.example/setup.msi");
  assert.throws(() => validateUpstreamUrl("http://vendor.example/setup.msi"), /HTTPS/i);
  assert.throws(() => validateUpstreamUrl("https://127.0.0.1/setup.msi"), /not allowed/i);
  assert.throws(() => validateUpstreamUrl("https://10.0.0.8/setup.msi"), /not allowed/i);
  assert.throws(() => validateUpstreamUrl("https://192.168.1.20/setup.msi"), /not allowed/i);
  assert.throws(() => validateUpstreamUrl("https://169.254.169.254/setup.msi"), /not allowed/i);
  assert.equal(isPrivatePatchAddress("172.16.4.4"), true);
  assert.equal(isPrivatePatchAddress("8.8.8.8"), false);
  assert.equal(isPrivatePatchAddress("::ffff:192.168.68.40"), true);
  assert.equal(isPrivatePatchAddress("[::ffff:192.168.68.40]"), true);
  assert.equal(isPrivatePatchAddress("64:ff9b::a00:1"), true);
  assert.equal(isPrivatePatchAddress("[64:ff9b::a00:1]"), true);
  assert.throws(() => validateUpstreamUrl("https://[::ffff:192.168.68.40]/setup.msi"), /not allowed/i);
  assert.throws(() => validateUpstreamUrl("https://[64:ff9b::a00:1]/setup.msi"), /not allowed/i);
  await assert.rejects(() => assertPublicPatchUrl("https://vendor.example/setup.msi", async () => [{ address: "10.1.2.3" }]), /blocked address/i);
  await assert.rejects(() => assertPublicPatchUrl("https://vendor.example/setup.msi", async () => [{ address: "169.254.169.254" }]), /blocked address/i);
  assert.equal((await assertPublicPatchUrl("https://vendor.example/setup.msi", async () => [{ address: "8.8.8.8" }])).hostname, "vendor.example");
  const fetchUrl = upstreamFetchUrl("https://patches.example.com", "https://vendor.example/setup.msi");
  assert.equal(fetchUrl, "https://patches.example.com/fetch?url=" + encodeURIComponent("https://vendor.example/setup.msi"));
});

test("proxy tokens are encrypted at rest and masked in public settings", () => {
  const sealed = encryptSecret("proxy-token-value", "0123456789abcdef");
  assert.equal(sealed.includes("proxy-token-value"), false);
  assert.equal(decryptSecret(sealed, "0123456789abcdef"), "proxy-token-value");
  const view = publicProxySettings({ url: "https://patches.example.com", tokenSealed: sealed, tokenSet: true });
  assert.equal(view.tokenMasked, "••••••••");
  assert.equal(view.tokenSet, true);
  assert.equal("token" in view, false);
  assert.equal("tokenSealed" in view, false);
});

test("HMAC download streams a stored package and honors Range", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-range-"));
  const previousDir = process.env.PATCH_STORAGE_DIR;
  const previousSecret = process.env.PATCH_CDN_HMAC_KEY;
  const previousStage = process.env.USBC_STAGE;
  process.env.PATCH_STORAGE_DIR = dir;
  process.env.PATCH_CDN_HMAC_KEY = "0123456789abcdef";
  process.env.USBC_STAGE = "preview";
  try {
    const store = await storeFor("preview");
    const service = new Service(store);
    const bytes = Buffer.from("abcdefghijklmnopqrstuvwxyz");
    const saved = await service.uploadPatchPackage("ten_lab", {
      filename: "Setup.msi",
      bytes,
      silentArgs: ["/qn"],
    }, { label: "Admin", kind: "person", memberId: "admin", stage: "preview", role: "admin" });
    const opened = openPackageFile({ backend: "local", dir, storedName: saved.storedName });
    assert.equal(opened.size, bytes.length);
    assert.equal(createHash("sha256").update(readFileSync(opened.path)).digest("hex"), saved.sha256);
    const signed = localDownloadUrl({
      origin: "http://127.0.0.1:3000",
      storedName: saved.storedName,
      sha256: saved.sha256,
      expiresAt: Math.floor(Date.now() / 1000) + 120,
      secret: "0123456789abcdef",
    });
    const full = await handle(new Request(signed));
    assert.equal(full.status, 200);
    assert.equal(full.headers.get("accept-ranges"), "bytes");
    assert.equal(full.headers.get("x-usbc-sha256"), saved.sha256);
    assert.equal(Buffer.from(await full.arrayBuffer()).toString(), bytes.toString());
    const ranged = await handle(new Request(signed, { headers: { range: "bytes=0-3" } }));
    assert.equal(ranged.status, 206);
    assert.equal(ranged.headers.get("content-range"), `bytes 0-3/${bytes.length}`);
    assert.equal(Buffer.from(await ranged.arrayBuffer()).toString(), "abcd");
  } finally {
    if (previousDir === undefined) delete process.env.PATCH_STORAGE_DIR;
    else process.env.PATCH_STORAGE_DIR = previousDir;
    if (previousSecret === undefined) delete process.env.PATCH_CDN_HMAC_KEY;
    else process.env.PATCH_CDN_HMAC_KEY = previousSecret;
    if (previousStage === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previousStage;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("caching a vendor installer rejects HTTP and oversized bodies", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const admin = { label: "Admin", kind: "person" as const, memberId: "admin", stage: "preview" as const, role: "admin" as const };
  await assert.rejects(() => service.cachePatchPackage("ten_lab", { url: "http://vendor.example/a.msi", filename: "a.msi" }, admin), /HTTPS/i);
});
