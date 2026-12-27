import { createHash } from "node:crypto";
import { expandGroupMembers } from "./ad.js";
import { GENESIS, seal, type ChainBody } from "./chain.js";
import { nowIso } from "./ids.js";
import { completePolicy, defaultDlpRules, emptyPolicy, resolvePolicy } from "./policy.js";
import { policyFingerprint } from "./sync.js";
import { issueToken } from "./unlock.js";
import type { DirectorySnapshot, Endpoint, Grant, Store, StoredPolicy, Tenant } from "./store.js";
import { writeBundleFile, type SignatureRecord } from "./signatures.js";
import type { AccessException, PolicyDocument } from "./types.js";
import { normalizeInventory, type PatchInventoryInput } from "./patches.js";

export const SAMPLE_LAB = "ten_lab";
export const SAMPLE_NORTHWIND = "ten_northwind";
export const SAMPLE_ENTRA_LAB = "11111111-2222-4333-8444-555555555555";
export const SAMPLE_ENTRA_NORTHWIND = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
export const GROUP_LAB = "11111111-1111-4111-8111-111111111111";
export const GROUP_APPROVERS = "33333333-3333-4333-8333-333333333333";
export const GROUP_FINANCE = "22222222-2222-4222-8222-222222222222";
export const GROUP_PLANT = "44444444-4444-4444-8444-444444444444";
export const GROUP_AD_LAB = "88888888-8888-4888-8888-888888888888";
export const GROUP_AD_PLANT = "55555555-5555-4555-8555-555555555555";
export const GROUP_AD_SHOP = "66666666-6666-4666-8666-666666666666";
export const GROUP_AD_APPROVERS = "77777777-7777-4777-8777-777777777777";
export const GROUP_USB_WRITE = "99999999-9999-4999-8999-999999999901";
export const GROUP_USB_READ = "99999999-9999-4999-8999-999999999902";
export const USER_FINANCE = "usr_finance";
export const USER_PLANT = "usr_plant";
export const USER_LAB = "usr_lab";
export const USER_MANAGER = "usr_manager";
export const SAMPLE_BASE_LAB = "DC=demo,DC=lab";
export const SAMPLE_BASE_NORTHWIND = "DC=northwind,DC=local";

const SAMPLE_ENTRA = new Set([SAMPLE_ENTRA_LAB, SAMPLE_ENTRA_NORTHWIND]);
const SAMPLE_BASES = new Set([SAMPLE_BASE_LAB, SAMPLE_BASE_NORTHWIND]);

export function isSampleDirectory(entraTenantId: string): boolean {
  return SAMPLE_ENTRA.has(entraTenantId);
}

export function isSampleBase(baseDn: string): boolean {
  return !baseDn || SAMPLE_BASES.has(baseDn);
}

function audit(store: Store, body: Omit<ChainBody, "seq"> & { clientEventId?: string }) {
  const last = store.lastEvent(body.tenantId);
  const seq = last ? last.seq + 1 : 1;
  const prev = last?.hash || GENESIS;
  const sealed = seal(prev, { ...body, seq });
  store.insertEvent({ ...sealed, clientEventId: body.clientEventId || "" });
}

function policy(partial: Partial<PolicyDocument>, name: string, id: string, tenantId: string, priority: number): StoredPolicy {
  const document = emptyPolicy();
  document.usb = partial.usb || document.usb;
  document.removable = { ...document.removable, ...partial.removable };
  document.channels = { ...document.channels, ...partial.channels };
  document.scope = partial.scope || document.scope;
  document.jit = { ...document.jit, ...partial.jit };
  if (partial.storage) {
    document.storage.defaultAccess = partial.storage.defaultAccess || document.storage.defaultAccess;
    if (partial.storage.groups) document.storage.groups = partial.storage.groups;
  }
  if (partial.exceptions) document.exceptions = partial.exceptions;
  if (partial.catalog) document.catalog = partial.catalog;
  if (partial.scan) document.scan = { ...document.scan, ...partial.scan };
  if (partial.scanExceptions) document.scanExceptions = partial.scanExceptions;
  if (partial.dlp) document.dlp = partial.dlp;
  return { id, tenantId, name, priority, version: 1, updatedAt: nowIso(), document };
}

/** Existing sample databases seeded before the Demo Lab approvers group was set. */
export function repairSampleLabApprovers(store: Store): void {
  const policy = store.getPolicy("pol_lab");
  if (!policy || policy.tenantId !== SAMPLE_LAB) return;
  const document = completePolicy(policy.document);
  if (document.jit.approverGroupId) return;
  document.jit = { ...document.jit, enabled: true, approverGroupId: GROUP_APPROVERS, approval: document.jit.approval || "security" };
  policy.document = document;
  store.updatePolicy(policy);
}

export function seedDemo(store: Store): void {
  const created = nowIso();
  const tenants: Tenant[] = [
    { id: SAMPLE_LAB, name: "Demo Lab", createdAt: created, entraTenantId: SAMPLE_ENTRA_LAB, adBaseDn: SAMPLE_BASE_LAB, setupDismissed: false },
    { id: SAMPLE_NORTHWIND, name: "Northwind Metals", createdAt: created, entraTenantId: SAMPLE_ENTRA_NORTHWIND, adBaseDn: SAMPLE_BASE_NORTHWIND, setupDismissed: false },
  ];
  for (const tenant of tenants) store.insertTenant(tenant);
  store.insertMembership({ id: "mem_lab_dev", tenantId: SAMPLE_LAB, memberId: "user:dev", role: "admin" });
  store.insertMembership({ id: "mem_nw_dev", tenantId: SAMPLE_NORTHWIND, memberId: "user:dev", role: "admin" });

  const recent = new Date(Date.now() - 2 * 60_000).toISOString();
  const stale = new Date(Date.now() - 3 * 24 * 3600_000).toISOString();
  const endpoints: Endpoint[] = [
    ep("ep_lab_linux", SAMPLE_LAB, "lab-deb12", "linux", "Debian 12", "", recent, "dev-lab-linux", [GROUP_LAB], "compliant", true, "lab@example.com", "clamav"),
    ep("ep_lab_win", SAMPLE_LAB, "lab-win11", "windows", "Windows 11", "", recent, "dev-lab-win", [GROUP_LAB, GROUP_AD_LAB], "compliant", true, "lab@example.com", "defender"),
    ep("ep_lab_jump", SAMPLE_LAB, "lab-jump", "windows", "Windows 11", "", recent, "", [GROUP_AD_LAB], "not_enrolled", true),
    ep("ep_nw_fin", SAMPLE_NORTHWIND, "finance-01", "windows", "Windows 11", "", recent, "dev-nw-fin", [GROUP_FINANCE], "compliant", true, "finance@example.com", "defender"),
    ep("ep_nw_plant", SAMPLE_NORTHWIND, "plant-floor", "windows", "Windows 11", "", recent, "dev-nw-plant", [GROUP_PLANT, GROUP_AD_PLANT, GROUP_AD_SHOP], "noncompliant", true, "plant@example.com", "defender"),
    ep("ep_nw_fs", SAMPLE_NORTHWIND, "fileserver", "linux", "Ubuntu 24.04", "", stale, "", [], "not_enrolled", true),
  ];
  for (const row of endpoints) store.insertEndpoint(row);

  const expires = new Date(Date.now() + 90 * 86400000).toISOString();
  store.insertPolicy(policy({
    usb: { defaultAction: "block", rules: [{ id: "rule_lab_token", action: "allow", vendorId: "1f90", productId: "2201", serial: "", class: "hid", comment: "Lab security key" }] },
    exceptions: [
      exception({ id: "ex_lab_pc", kind: "computer", access: "allow", endpointId: "ep_lab_win", hostname: "lab-win11", owner: "Dev Viewer", reason: "Lab bench PC", expiresAt: expires, createdAt: created }),
      exception({ id: "ex_lab_bench", kind: "user", access: "allow", upn: "bench@example.com", owner: "Lab owner", reason: "Spare bench account", expiresAt: expires, createdAt: created }),
    ],
    scan: { maxSignatureAgeHours: 72, yaraEnabled: false, yaraRules: "", forceBeforeMount: true },
    scanExceptions: [{
      id: "sx_lab_hash", kind: "sha256", serial: "", sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      pathPattern: "", upn: "", groupId: "", owner: "Lab owner", reason: "Known empty placeholder file", expiresAt: expires, createdAt: created,
    }],
    dlp: { enabled: true, rules: defaultDlpRules() },
    catalog: ["LAB-01", "LAB-02", "LAB-03", "LAB-04", "LAB-05", "LAB-06", "LAB-07", "LAB-08", "LAB-09", "LAB-10"].map((serial, index) => ({ id: `cat_${serial}`, vendorId: "0b0d", productId: "5501", serial, class: "storage", comment: `Known lab drive ${index + 1}` })),
    jit: { enabled: true, maxMinutes: 240, approverGroupId: GROUP_APPROVERS, approval: "security" },
  }, "Office baseline", "pol_lab", SAMPLE_LAB, 100));
  store.insertPolicy(policy({
    usb: { defaultAction: "block", rules: [] },
    storage: { defaultAccess: "block", groups: [
      { id: "grp_usb_write", groupId: GROUP_USB_WRITE, access: "write" },
      { id: "grp_usb_read", groupId: GROUP_USB_READ, access: "read" },
    ] },
    exceptions: [exception({ id: "ex_archive", kind: "device", access: "allow", vendorId: "1a2b", productId: "1001", serial: "NW-ARCH-001", limitGroupIds: [GROUP_USB_WRITE], owner: "Jordan Lee", reason: "Company archive drive", expiresAt: expires, createdAt: created })],
    jit: { enabled: true, maxMinutes: 120, approverGroupId: GROUP_APPROVERS, approval: "security" },
  }, "Office baseline", "pol_nw", SAMPLE_NORTHWIND, 100));
  store.insertPolicy(policy({
    usb: { defaultAction: "block", rules: [] },
    channels: { printer: "block", wifi: "allow", bluetooth: "block", camera: "block", mtp: "block", keyboard: "block", usbNetwork: "block", vendor: "audit", serial: "audit", adb: "block" },
    scope: { kind: "groups", groupIds: [GROUP_PLANT] },
    jit: { enabled: true, maxMinutes: 60, approverGroupId: GROUP_APPROVERS, approval: "security" },
  }, "Plant floor", "pol_nw_plant", SAMPLE_NORTHWIND, 10));

  const devices = [
    ["dev1", SAMPLE_LAB, "ep_lab_linux", "0b0d", "5501", "YARD-1", "storage", "Yard USB stick", "block"],
    ["dev2", SAMPLE_LAB, "ep_lab_win", "1f90", "2201", "LAB-KEY-1", "hid", "Lab security key", "allow"],
    ["dev3", SAMPLE_NORTHWIND, "ep_nw_fin", "1a2b", "1001", "NW-ARCH-001", "storage", "Finance archive drive", "allow"],
    ["dev4", SAMPLE_NORTHWIND, "ep_nw_fin", "22aa", "0101", "PHONE-9", "mtp", "Field phone", "block"],
    ["dev5", SAMPLE_NORTHWIND, "ep_nw_plant", "0b0d", "5501", "SHOP-2", "storage", "Shop floor stick", "block"],
  ] as const;
  for (const [id, tenantId, endpointId, vendorId, productId, serial, className, name, lastDecision] of devices) {
    store.upsertDevice({ id, tenantId, endpointId, vendorId, productId, serial, className, name, lastDecision, lastSeenAt: recent });
  }

  const ago = (hours: number) => new Date(Date.now() - hours * 3600_000).toISOString();
  record(store, SAMPLE_LAB, "ep_lab_linux", "device.blocked", "block", "0b0d", "5501", "YARD-1", "storage", "Yard USB stick", "default for removable storage", ago(5), "", "lab@example.com");
  record(store, SAMPLE_LAB, "ep_lab_win", "device.allowed", "allow", "1f90", "2201", "LAB-KEY-1", "hid", "Lab security key", "usb rule", ago(4), "rule_lab_token", "lab@example.com");
  record(store, SAMPLE_LAB, "ep_lab_linux", "device.blocked", "block", "abcd", "0001", "DUCK-1", "keyboard", "Unknown keyboard", "keyboard policy", ago(1), "", "lab@example.com");
  record(store, SAMPLE_NORTHWIND, "ep_nw_fin", "device.allowed", "allow", "1a2b", "1001", "NW-ARCH-001", "storage", "Finance archive drive", "device exception", ago(6), "ex_archive", "finance@example.com");
  record(store, SAMPLE_NORTHWIND, "ep_nw_fin", "device.blocked", "block", "22aa", "0101", "PHONE-9", "mtp", "Field phone", "channel policy", ago(3), "", "finance@example.com");
  record(store, SAMPLE_NORTHWIND, "ep_nw_plant", "device.blocked", "block", "0b0d", "5501", "SHOP-2", "storage", "Shop floor stick", "default for removable storage", ago(2), "", "plant@example.com");
  store.putRecord({
    id: "use_sample_fin", tenantId: SAMPLE_NORTHWIND, kind: "usage",
    json: { id: "use_sample_fin", at: ago(6), user: "finance@example.com", computer: "finance-01", vendorId: "1a2b", productId: "1001", serial: "NW-ARCH-001", bytes: 8_589_934_592, access: "write" },
  });
  record(store, SAMPLE_NORTHWIND, "ep_nw_fin", "storage.used", "write", "1a2b", "1001", "NW-ARCH-001", "storage", "Finance archive drive", "finance@example.com wrote 8589934592 bytes on finance-01", ago(6), "", "finance@example.com");

  const pending: Grant = {
    id: "gr_pending", tenantId: SAMPLE_NORTHWIND, endpointId: "ep_nw_fin",
    vendorId: "22aa", productId: "0101", serial: "PHONE-9", className: "mtp", deviceName: "Field phone",
    reason: "Need photos from the site visit", minutes: 60, status: "pending",
    subjectUpn: "finance@example.com", subjectSid: "S-1-5-21-111-222-333-1101", access: "write",
    requestedAt: ago(1), decidedAt: "", expiresAt: "", approver: "", code: "", clientRequestId: "req-phone", expiryAudited: false,
  };
  store.insertGrant(pending);
  audit(store, blank(SAMPLE_NORTHWIND, "ep_nw_fin", "jit.requested", "pending", "22aa", "0101", "PHONE-9", "mtp", "Field phone", "Need photos from the site visit", ago(1), "gr_pending"));

  const expiry = Math.floor(Date.now() / 1000) + 2 * 3600;
  const approvedCode = issueToken({
    endpointId: "ep_lab_win", subjectUpn: "lab@example.com", subjectSid: "S-1-5-21-111-222-333-1103",
    vendorId: "0b0d", productId: "5501", serial: "LAB-TEMP", className: "storage", exp: expiry, nonce: "sample-lab-temp",
  });
  const approved: Grant = {
    id: "gr_approved", tenantId: SAMPLE_LAB, endpointId: "ep_lab_win",
    vendorId: "0b0d", productId: "5501", serial: "LAB-TEMP", className: "storage", deviceName: "Visitor drive",
    reason: "Client dropped off a drawing set", minutes: 120, status: "approved",
    requestedAt: ago(2), decidedAt: ago(2), expiresAt: new Date(expiry * 1000).toISOString(), approver: "Dev Viewer",
    code: approvedCode, clientRequestId: "req-visitor", expiryAudited: false,
    subjectUpn: "lab@example.com", subjectSid: "S-1-5-21-111-222-333-1103", access: "write",
  };
  store.insertGrant(approved);
  audit(store, blank(SAMPLE_LAB, "ep_lab_win", "jit.approved", "allow", "0b0d", "5501", "LAB-TEMP", "storage", "Visitor drive", "Approved for 120 minutes", ago(2), "gr_approved"));

  const expired: Grant = {
    id: "gr_expired", tenantId: SAMPLE_NORTHWIND, endpointId: "ep_nw_plant",
    vendorId: "0b0d", productId: "5501", serial: "OLD-1", className: "storage", deviceName: "Old stick",
    reason: "One-time firmware copy", minutes: 30, status: "expired",
    requestedAt: ago(30), decidedAt: ago(29), expiresAt: ago(28), approver: "Dev Viewer",
    code: "", clientRequestId: "req-old", expiryAudited: true,
  };
  store.insertGrant(expired);
  audit(store, blank(SAMPLE_NORTHWIND, "ep_nw_plant", "jit.expired", "block", "0b0d", "5501", "OLD-1", "storage", "Old stick", "Temporary access ended", ago(28), "gr_expired"));

  store.setDirectory(SAMPLE_LAB, sampleSnapshot(SAMPLE_ENTRA_LAB));
  store.setDirectory(SAMPLE_NORTHWIND, sampleSnapshot(SAMPLE_ENTRA_NORTHWIND));
  paintSync(store);
  seedPatchInventory(store);
  seedWave2(store, ago);
}

function seedWave2(store: Store, ago: (hours: number) => string) {
  const off = new Date();
  off.setUTCHours(2, 15, 0, 0);
  const samples = [
    ["LAB-01", "0b0d", "5501", 4, 1_000_000],
    ["LAB-02", "0b0d", "5502", 3, 2_000_000],
    ["LAB-03", "0781", "5567", 6, 8_000_000],
    ["LAB-04", "0781", "5583", 2, 500_000],
    ["LAB-05", "090c", "1000", 5, 3_000_000],
    ["LAB-06", "13fe", "4200", 7, 12_000_000],
    ["LAB-07", "1f75", "0917", 1, 250_000],
    ["LAB-08", "058f", "6387", 4, 4_000_000],
    ["LAB-09", "048d", "1234", 3, 900_000],
    ["LAB-10", "0951", "1666", 8, 20_000_000],
  ] as const;
  samples.forEach(([serial, vendorId, productId, mounts, bytes], index) => {
    store.upsertDevice({ id: `dev_lab_${index}`, tenantId: SAMPLE_LAB, endpointId: "ep_lab_win", vendorId, productId, serial, className: "storage", name: `Lab drive ${index + 1}`, lastDecision: "allow", lastSeenAt: ago(index + 1) });
    for (let mount = 0; mount < mounts; mount += 1) {
      record(store, SAMPLE_LAB, "ep_lab_win", "device.allowed", "allow", vendorId, productId, serial, "storage", `Lab drive ${index + 1}`, "group rule", ago(index + mount + 1), "", "lab@example.com");
    }
    store.putRecord({
      id: `use_lab_${index}`, tenantId: SAMPLE_LAB, kind: "usage",
      json: { id: `use_lab_${index}`, at: ago(index + 2), user: "lab@example.com", computer: "lab-win11", vendorId, productId, serial, bytes, access: "write" },
    });
  });
  for (const [id, bytes, hours] of [["use_lab_base_a", 1_000, 400], ["use_lab_base_b", 1_200, 300], ["use_lab_spike", 9_000_000_000, 20]] as const) {
    store.putRecord({
      id, tenantId: SAMPLE_LAB, kind: "usage",
      json: { id, at: ago(hours), user: "lab@example.com", computer: "lab-win11", vendorId: "0951", productId: "1666", serial: "LAB-10", bytes, access: "write" },
    });
  }
  store.putRecord({
    id: "use_lab_off", tenantId: SAMPLE_LAB, kind: "usage",
    json: { id: "use_lab_off", at: off.toISOString(), user: "lab@example.com", computer: "lab-win11", vendorId: "0b0d", productId: "5501", serial: "LAB-01", bytes: 4096, access: "write" },
  });
  store.upsertDevice({ id: "dev_lab_new", tenantId: SAMPLE_LAB, endpointId: "ep_lab_win", vendorId: "abcd", productId: "0002", serial: "NEW-SERIAL-9", className: "storage", name: "Unrecognized stick", lastDecision: "block", lastSeenAt: ago(1) });
  for (const hours of [1, 1.2, 1.4]) {
    record(store, SAMPLE_LAB, "ep_lab_linux", "device.blocked", "block", "0b0d", "5501", "RAPID-1", "storage", "Rapid stick", "default for removable storage", ago(hours), "", "lab@example.com");
  }
  const scan = (id: string, type: string, outcome: string, threat = "") => {
    const detail = JSON.stringify({
      engine: "clamav", engineVersion: "1.4.2", signatureVersion: "daily-27650", signatureAgeHours: 6,
      durationMs: 1800, filesScanned: 42, detections: threat ? [{ name: threat, sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", path: "sample.bin" }] : [],
      exceptionId: outcome === "exempt" ? "sx_lab_hash" : "", outcome, summary: threat ? `Threat ${threat}` : `Scan ${outcome}`, threat,
    });
    record(store, SAMPLE_LAB, "ep_lab_win", type, outcome === "clean" || outcome === "exempt" ? "allow" : "block", "0951", "1666", "LAB-10", "storage", "Lab drive 10", detail, ago(id === "clean" ? 3 : 2), "", "lab@example.com");
  };
  seedSignatures(store, ago);
  scan("clean", "scan.clean", "clean");
  scan("infected", "scan.infected", "infected", "Test.Sample.Signature");
  scan("failed", "scan.failed", "failed");
  scan("exempt", "scan.exempt", "exempt");
  record(store, SAMPLE_LAB, "ep_lab_win", "dlp.block", "block", "0951", "1666", "LAB-10", "storage", "Lab drive 10", JSON.stringify({ detector: "credit-card", rule: "Credit card", path: "cards.txt", sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", masked: "************4242", count: 1, action: "block", user: "lab@example.com" }), ago(2), "", "lab@example.com");
  record(store, SAMPLE_LAB, "ep_lab_win", "dlp.audit", "audit", "0951", "1666", "LAB-10", "storage", "Lab drive 10", JSON.stringify({ detector: "email", rule: "Email address", path: "notes.txt", sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", masked: "***@***", count: 2, action: "audit", user: "lab@example.com" }), ago(2.5), "", "lab@example.com");
}

function seedSignatures(store: Store, ago: (hours: number) => string) {
  const activeBytes = Buffer.from("ClamAV-VDB:daily-27651\nDemo Lab mirror\n");
  const previousBytes = Buffer.from("ClamAV-VDB:daily-27001\nprevious offline bundle\n");
  const yaraBytes = Buffer.from("rule demo_placeholder { condition: false }\n");
  const active = putSignature(store, {
    id: "sig_lab_daily", tenantId: SAMPLE_LAB, engine: "clamav", version: "daily-27651", publishedAt: ago(6), importedAt: ago(5),
    importedBy: "Lab owner", source: "url", sha256: digest(activeBytes), sizeBytes: activeBytes.length, active: true, fileName: "daily.cvd",
  }, activeBytes);
  putSignature(store, {
    id: "sig_lab_previous", tenantId: SAMPLE_LAB, engine: "clamav", version: "daily-27001", publishedAt: ago(240), importedAt: ago(240),
    importedBy: "Lab owner", source: "upload", sha256: digest(previousBytes), sizeBytes: previousBytes.length, active: false, fileName: "daily-27001.cvd",
  }, previousBytes);
  putSignature(store, {
    id: "sig_lab_yara", tenantId: SAMPLE_LAB, engine: "yara", version: "lab-rules-3", publishedAt: ago(30), importedAt: ago(30),
    importedBy: "Lab owner", source: "upload", sha256: digest(yaraBytes), sizeBytes: yaraBytes.length, active: false, fileName: "lab.yar",
  }, yaraBytes);
  const linux = store.getEndpoint("ep_lab_linux");
  const win = store.getEndpoint("ep_lab_win");
  if (linux) {
    linux.appliedSignatureSha256 = active.sha256;
    linux.appliedSignatureVersion = active.version;
    linux.appliedSignatureAt = ago(1);
    store.updateEndpoint(linux);
  }
  if (win) {
    win.appliedSignatureSha256 = digest(previousBytes);
    win.appliedSignatureVersion = "daily-27001";
    win.appliedSignatureAt = ago(48);
    store.updateEndpoint(win);
  }
}

function putSignature(store: Store, row: SignatureRecord, bytes: Buffer): SignatureRecord {
  writeBundleFile(row.tenantId, row.id, bytes);
  store.putRecord({ id: row.id, tenantId: row.tenantId, kind: "av-signature", json: row });
  return row;
}

function digest(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function seedPatchInventory(store: Store) {
  const collectedAt = nowIso();
  const samples = [
    { id: "ep_lab_win", tenantId: SAMPLE_LAB, hostname: "lab-win11", apps: [{ name: "PortCrest Agent", version: "2612.13", publisher: "PortCrest", installedAt: "20261201", productCode: "", uninstall: "" }, { name: "Mozilla Firefox", version: "133.0", publisher: "Mozilla", installedAt: "20261112", productCode: "", uninstall: "" }], osUpdates: [{ kb: "KB5034123", title: "2026-12 Cumulative Update", severity: "Critical" as const, rebootRequired: true, publishedAt: "2026-12-10T00:00:00Z" }], winget: [{ id: "Mozilla.Firefox", name: "Firefox", version: "133.0", available: "134.0" }], rebootPending: true },
    { id: "ep_lab_linux", tenantId: SAMPLE_LAB, hostname: "lab-linux", apps: [{ name: "PortCrest Agent", version: "2612.13", publisher: "PortCrest", installedAt: "20261201", productCode: "", uninstall: "" }], osUpdates: [], winget: [], rebootPending: false },
  ] as Array<PatchInventoryInput & { id: string; tenantId: string; hostname: string }>;
  for (const sample of samples) {
    const inventory = { ...normalizeInventory(sample, Date.parse(collectedAt)), endpointId: sample.id, hostname: sample.hostname, collectedAt };
    store.putRecord({ id: `patchinv_${sample.id}`, tenantId: sample.tenantId, kind: "patch-inventory", json: inventory });
  }
}

function paintSync(store: Store) {
  const now = Date.now();
  const recent = new Date(now - 2 * 60_000).toISOString();
  const earlier = new Date(now - 30 * 60_000).toISOString();
  for (const endpoint of [...store.listEndpoints(SAMPLE_LAB), ...store.listEndpoints(SAMPLE_NORTHWIND)]) {
    const policy = resolvePolicy(store.listPolicies(endpoint.tenantId), { groupIds: endpoint.groupIds, intune: endpoint.intune });
    const document = completePolicy(policy?.document || emptyPolicy());
    const generation = endpoint.id === "ep_lab_win" ? 2 : 1;
    const hash = policyFingerprint({ policyId: policy?.id || "", version: policy?.version || 1, syncGeneration: generation, document });
    const previous = policyFingerprint({ policyId: policy?.id || "", version: policy?.version || 1, syncGeneration: 1, document });
    endpoint.syncGeneration = generation;
    endpoint.appliedPolicyVersion = policy?.version || 1;
    if (endpoint.id === "ep_lab_win") {
      endpoint.appliedPolicyHash = previous;
      endpoint.appliedSyncGeneration = 1;
      endpoint.syncRequestedAt = recent;
      endpoint.lastSyncAt = earlier;
      endpoint.agentVersion = "2612.13";
      endpoint.trayVersion = "2612.13";
    } else if (endpoint.id === "ep_lab_jump") {
      endpoint.appliedPolicyHash = "stale-sample";
      endpoint.syncRequestedAt = earlier;
      endpoint.lastSyncAt = recent;
      endpoint.agentVersion = "0.0.9";
      endpoint.trayVersion = "0.0.9";
    } else if (endpoint.id === "ep_nw_plant") {
      endpoint.syncGeneration = 1;
      endpoint.appliedPolicyHash = policyFingerprint({ policyId: policy?.id || "", version: policy?.version || 1, syncGeneration: 1, document });
      endpoint.syncRequestedAt = earlier;
      endpoint.lastSyncAt = recent;
      endpoint.agentVersion = "0.0.8";
      endpoint.trayVersion = "0.0.8";
    } else if (endpoint.id === "ep_nw_fs") {
      endpoint.appliedPolicyHash = hash;
      endpoint.syncRequestedAt = new Date(now - 4 * 86400000).toISOString();
      endpoint.lastSyncAt = new Date(now - 3 * 86400000).toISOString();
      endpoint.agentVersion = "0.0.9";
      endpoint.trayVersion = "0.0.9";
    } else {
      endpoint.appliedPolicyHash = hash;
      endpoint.appliedSyncGeneration = generation;
      endpoint.syncRequestedAt = earlier;
      endpoint.lastSyncAt = recent;
      endpoint.agentVersion = "2612.13";
      endpoint.trayVersion = "2612.13";
    }
    store.updateEndpoint(endpoint);
  }
}

export function sampleSnapshot(entraTenantId: string): DirectorySnapshot {
  const syncedAt = nowIso();
  if (entraTenantId === SAMPLE_ENTRA_NORTHWIND) {
    return {
      source: "sample",
      syncedAt,
      entraTenantId,
      users: [
        { id: USER_FINANCE, upn: "finance@example.com", sid: "S-1-5-21-111-222-333-1101", name: "Finance user", managerObjectId: USER_MANAGER, managerUpn: "manager@example.com", riskLevel: "none", riskState: "none" },
        { id: USER_PLANT, upn: "plant@example.com", sid: "S-1-5-21-111-222-333-1102", name: "Plant user", managerObjectId: USER_MANAGER, managerUpn: "manager@example.com", riskLevel: "none", riskState: "none" },
        { id: USER_MANAGER, upn: "manager@example.com", sid: "S-1-5-21-111-222-333-1109", name: "People manager", riskLevel: "none", riskState: "none" },
      ],
      groups: expandGroupMembers([
        { id: GROUP_FINANCE, name: "Finance USB exceptions", description: "Finance team computers", memberIds: ["dev-nw-fin"], source: "entra" as const },
        { id: GROUP_PLANT, name: "Plant floor kiosks", description: "Shop floor computers", memberIds: ["dev-nw-plant"], source: "entra" as const },
        { id: GROUP_USB_WRITE, name: "USB storage allowed", description: "May use any removable drive after a clean scan", memberIds: [USER_FINANCE, "finance@example.com"], source: "entra" as const, owner: "Jordan Lee" },
        { id: GROUP_USB_READ, name: "USB read-only", description: "May read removable drives after a clean scan", memberIds: [USER_PLANT, "plant@example.com"], source: "entra" as const, owner: "Jordan Lee" },
        { id: GROUP_APPROVERS, name: "Access approvers", description: "Can approve temporary USB access", memberIds: ["sample-admin", "user:dev"], source: "entra" as const },
        { id: GROUP_AD_PLANT, name: "Plant PCs", description: "Domain computers at the plant. Nested under Shop floor computers.", memberIds: ["plant-floor"], source: "ad" as const, sam: "PlantPCs" },
        { id: GROUP_AD_SHOP, name: "Shop floor computers", description: "Includes the nested Plant PCs group.", memberIds: [GROUP_AD_PLANT], source: "ad" as const, sam: "ShopFloor" },
        { id: GROUP_AD_APPROVERS, name: "AD access approvers", description: "On-prem group that can approve temporary USB access", memberIds: ["sample-admin", "user:dev"], source: "ad" as const, sam: "ADApprovers" },
      ]),
      intuneDevices: [
        { id: "intune-fin", name: "finance-01", compliance: "compliant", os: "Windows", entraDeviceId: "dev-nw-fin", user: "finance@example.com", enrolledAt: syncedAt, lastSync: syncedAt },
        { id: "intune-plant", name: "plant-floor", compliance: "noncompliant", os: "Windows", entraDeviceId: "dev-nw-plant", user: "plant@example.com", enrolledAt: syncedAt, lastSync: syncedAt },
      ],
      riskStatus: "ok",
      riskWarning: "",
    };
  }
  return {
    source: "sample",
    syncedAt,
    entraTenantId: entraTenantId || SAMPLE_ENTRA_LAB,
    users: [
      { id: USER_LAB, upn: "lab@example.com", sid: "S-1-5-21-111-222-333-1103", name: "Lab user", managerObjectId: USER_MANAGER, managerUpn: "manager@example.com", riskLevel: "none", riskState: "none" },
    ],
    groups: expandGroupMembers([
      { id: GROUP_LAB, name: "Lab staff", description: "People and computers in the lab", memberIds: ["dev-lab-linux", "dev-lab-win", "sample-admin"], source: "entra" as const },
      { id: GROUP_APPROVERS, name: "Access approvers", description: "Can approve temporary USB access", memberIds: ["sample-admin", "user:dev"], source: "entra" as const },
      { id: GROUP_AD_LAB, name: "Lab computers", description: "Domain computers in the lab, including computers that are not in Intune", memberIds: ["lab-win11", "lab-jump"], source: "ad" as const, sam: "LabComputers" },
    ]),
    intuneDevices: [
      { id: "intune-lab-linux", name: "lab-deb12", compliance: "compliant", os: "Linux", entraDeviceId: "dev-lab-linux", user: "lab@example.com", enrolledAt: syncedAt, lastSync: syncedAt },
      { id: "intune-lab-win", name: "lab-win11", compliance: "compliant", os: "Windows", entraDeviceId: "dev-lab-win", user: "lab@example.com", enrolledAt: syncedAt, lastSync: syncedAt },
    ],
    riskStatus: "ok",
    riskWarning: "",
  };
}

function exception(partial: Partial<AccessException> & Pick<AccessException, "id" | "kind" | "access" | "owner" | "reason">): AccessException {
  return {
    upn: "", sid: "", vendorId: "", productId: "", serial: "", limitGroupIds: [], limitUsers: [], endpointId: "", hostname: "",
    scanExempt: false, encryptionExempt: false, expiresAt: "", createdAt: nowIso(), expiryNoted: false, ...partial,
  };
}

function ep(id: string, tenantId: string, hostname: string, os: string, osVersion: string, unlockKey: string, lastSeenAt: string, entraDeviceId: string, groupIds: string[], intune: Endpoint["intune"], sample: boolean, consoleUser = "", scanner = ""): Endpoint {
  return {
    id, tenantId, hostname, os, osVersion, agentVersion: "2612.13", trayVersion: "2612.13", tokenHash: "", certFingerprint: "", unlockKey,
    lastSeenAt, createdAt: nowIso(), entraDeviceId, groupIds, reportedAdGroups: [], intune, sample,
    tokenExpiresAt: "", revokedAt: "", consoleUser, scanner,
  };
}

function record(store: Store, tenantId: string, endpointId: string, type: string, decision: string, vendorId: string, productId: string, serial: string, className: string, name: string, detail: string, observedAt: string, ruleId: string, actor = "sample") {
  audit(store, { ...blank(tenantId, endpointId, type, decision, vendorId, productId, serial, className, name, detail, observedAt, "", ruleId), actor });
}

function blank(tenantId: string, endpointId: string, type: string, decision: string, vendorId: string, productId: string, serial: string, className: string, deviceName: string, detail: string, observedAt: string, grantId: string, ruleId = ""): Omit<ChainBody, "seq"> {
  return {
    recordedAt: observedAt, observedAt, tenantId, endpointId, type, decision, ruleId, detail,
    actor: "sample", vendorId, productId, serial, class: className, deviceName, grantId, source: "server",
  };
}
