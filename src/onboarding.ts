import { completePolicy } from "./policy.js";
import type { DirectorySnapshot } from "./store.js";
import type { PolicyDocument } from "./types.js";
import { effectivePreview } from "./wave2.js";

export const ENTRA_PERMISSIONS = ["Group.Read.All", "GroupMember.Read.All", "DeviceManagementManagedDevices.Read.All"];

export function entraChecklist(input: { demo: boolean; configured: boolean; directory?: DirectorySnapshot | null }) {
  const devices = input.directory?.intuneDevices || [];
  const groups = (input.directory?.groups || []).filter((group) => group.source !== "ad");
  const connected = input.demo || input.configured;
  return {
    mode: input.demo ? "demo" : connected ? "live" : "unconfigured",
    permissions: ENTRA_PERMISSIONS.map((name) => ({ name, granted: connected })),
    devices: devices.map((device) => ({ name: device.name, user: device.user, compliance: device.compliance, os: device.os })),
    groups: groups.map((group) => ({ id: group.id, name: group.name, members: group.memberIds.length })),
    steps: [
      { id: "app", label: "App registration created in the directory", done: connected },
      { id: "consent", label: "Admin consent granted for group and device read", done: connected },
      { id: "test", label: "Test connection returned devices", done: devices.length > 0 },
      { id: "scope", label: "Choose which groups receive the agent", done: false },
    ],
  };
}

export function adChecklist(input: { url: string; baseDn: string; bindDn: string; demo: boolean; directory?: DirectorySnapshot | null }) {
  const urlOk = input.url.startsWith("ldaps://") || input.demo;
  const baseOk = /^([A-Za-z]+=[^,]+)(,[A-Za-z]+=[^,]+)*$/.test(input.baseDn) || (input.demo && Boolean(input.baseDn));
  const bindOk = input.bindDn.includes("=") || input.demo;
  const groups = (input.directory?.groups || []).filter((group) => group.source === "ad");
  return {
    mode: input.demo ? "demo" : "check",
    ok: Boolean(urlOk && baseOk && bindOk),
    tls: input.demo ? "Sample directory. No socket was opened." : urlOk ? "LDAPS URL uses TLS." : "The URL must start with ldaps://.",
    groups: groups.map((group) => ({ id: group.id, name: group.name, members: group.memberIds.length })),
    steps: [
      { id: "url", label: "LDAPS URL", done: urlOk, detail: input.url || "ldaps://directory.example:636" },
      { id: "base", label: "Base DN", done: baseOk, detail: input.baseDn },
      { id: "bind", label: "Read-only bind account", done: bindOk, detail: input.bindDn ? "Bind account present" : "Missing" },
      { id: "tls", label: "TLS and test bind", done: input.demo ? groups.length > 0 : urlOk && bindOk, detail: input.demo ? "Sample groups loaded" : "Live bind runs only when a connector is configured" },
    ],
  };
}

export function userPreview(input: { source: "entra" | "ad" | "local"; upn: string; policy?: Partial<PolicyDocument>; directory?: DirectorySnapshot | null; approverGroupId?: string }) {
  const users = (input.directory?.users || []).filter((user) => input.source !== "ad" || user.sid);
  const person = users.find((user) => user.upn.toLowerCase() === input.upn.toLowerCase()) || users[0];
  const groups = (input.directory?.groups || []).filter((group) => input.source === "local" ? false : input.source === "ad" ? group.source === "ad" : group.source !== "ad");
  const groupIds = person ? groups.filter((group) => group.memberIds.includes(person.id) || group.memberIds.some((member) => member.toLowerCase() === person.upn.toLowerCase())).map((group) => group.id) : [];
  const document = completePolicy(input.policy);
  if (input.approverGroupId) document.jit = { ...document.jit, approverGroupId: input.approverGroupId, enabled: true };
  const preview = person ? effectivePreview(document, { upn: person.upn, sid: person.sid, groupIds }) : { access: "block", reason: "no person selected", scan: "skip" };
  return {
    source: input.source,
    person: person ? { name: person.name, upn: person.upn } : null,
    groups: groups.map((group) => ({ id: group.id, name: group.name })),
    approverGroupId: document.jit.approverGroupId,
    preview,
  };
}

export function devicePreview(input: { vendorId: string; productId: string; serial: string; className: string; owner: string; encryption: boolean; scanException: boolean }) {
  const vendor = input.vendorId.trim().toLowerCase();
  const product = input.productId.trim().toLowerCase();
  const serial = input.serial.trim();
  const error = !/^[0-9a-f]{1,4}$/.test(vendor) || !/^[0-9a-f]{1,4}$/.test(product)
    ? "Vendor and product IDs are four hex digits, like 1a2b."
    : !/^[A-Za-z0-9._-]{1,64}$/.test(serial)
      ? "Serial uses letters, numbers, dots, or dashes."
      : input.owner.trim().length < 2
        ? "Name an owner."
        : null;
  return {
    error,
    rule: {
      action: "allow",
      vendorId: vendor.padStart(4, "0"),
      productId: product.padStart(4, "0"),
      serial,
      class: input.className || "storage",
      comment: `${input.owner.trim()} device`,
      readOnly: false,
    },
    encryption: input.encryption ? "Encryption required for this onboarding. The policy encryption rule still applies." : "Encryption is not required by this step.",
    scanException: input.scanException ? { kind: "serial", serial, owner: input.owner.trim(), reason: "Onboarding exception" } : null,
  };
}
