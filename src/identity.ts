import { expandGroupMembers } from "./ad.js";
import type { DirectoryGroup, DirectorySnapshot, DirectoryUser } from "./store.js";

export type SessionHint = { upn?: string; sid?: string; name?: string; objectId?: string };

export type ResolvedIdentity = {
  id: string;
  upn: string;
  sid: string;
  name: string;
  objectId: string;
  sam: string;
  groupIds: string[];
  managerObjectId: string;
  managerUpn: string;
  riskLevel: string;
  riskState: string;
};

type DirectoryView = Pick<DirectorySnapshot, "users" | "groups"> | undefined;

// Group ids come only from the directory snapshot. An agent-supplied list is never an argument.
export function groupsForIdentity(snapshot: DirectoryView, person: SessionHint): string[] {
  return resolveIdentity(snapshot, person)?.groupIds ?? [];
}

// resolveIdentity maps a console logon to one directory person.
// A SID, Entra object id, or exact email wins. A bare logon matches one local-part or sAMAccountName.
// Zero matches, two matches, or a SID that disagrees with the email are unresolved.
export function resolveIdentity(snapshot: DirectoryView, person: SessionHint): ResolvedIdentity | null {
  const users = snapshot?.users || [];
  if (users.length === 0) return null;
  const upn = (person.upn || "").trim().toLowerCase();
  const sid = (person.sid || "").trim().toLowerCase();
  const objectId = (person.objectId || objectIdFromEntraSid(person.sid) || "").trim().toLowerCase();
  const name = (person.name || "").trim().toLowerCase();
  const strong = unique(users.filter((user) => strongMatch(user, sid, objectId)));
  if (sid || objectId) {
    if (strong.length !== 1) return null;
    if (!agrees(strong[0], upn)) return null;
    return pack(snapshot, strong[0]);
  }
  if (upn.includes("@")) {
    const matches = unique(users.filter((user) => user.upn.toLowerCase() === upn));
    return matches.length === 1 ? pack(snapshot, matches[0]) : null;
  }
  const logon = upn || name;
  if (!logon) return null;
  const byLogon = unique(users.filter((user) => logonKey(user, logon)));
  if (byLogon.length === 1) return pack(snapshot, byLogon[0]);
  if (byLogon.length > 1) return null;
  const byName = unique(users.filter((user) => user.name.toLowerCase() === logon));
  return byName.length === 1 ? pack(snapshot, byName[0]) : null;
}

function agrees(user: DirectoryUser, upn: string): boolean {
  if (!upn) return true;
  if (upn.includes("@")) return user.upn.toLowerCase() === upn;
  return logonKey(user, upn);
}

function logonKey(user: DirectoryUser, logon: string): boolean {
  const local = user.upn.toLowerCase().split("@")[0] || "";
  const sam = (user.sam || "").toLowerCase();
  return (local !== "" && local === logon) || (sam !== "" && sam === logon);
}

function strongMatch(user: DirectoryUser, sid: string, objectId: string): boolean {
  const values = [user.sid, user.objectId || "", user.id].map((value) => value.toLowerCase()).filter(Boolean);
  if (sid && values.includes(sid)) return true;
  return Boolean(objectId) && values.includes(objectId);
}

function unique(users: DirectoryUser[]): DirectoryUser[] {
  return [...new Map(users.map((user) => [user.id || user.upn || user.sid, user])).values()];
}

function pack(snapshot: DirectoryView, user: DirectoryUser): ResolvedIdentity {
  const keys = new Set([user.id, user.upn, user.sid, user.objectId || "", user.sam || ""].map((value) => value.toLowerCase()).filter(Boolean));
  const ids = new Set<string>();
  for (const group of expandGroupMembers((snapshot?.groups || []) as DirectoryGroup[])) {
    if (group.memberIds.some((member) => keys.has(member.toLowerCase()))) ids.add(group.id);
  }
  return {
    id: user.id,
    upn: user.upn,
    sid: user.sid,
    name: user.name,
    objectId: user.objectId || user.id,
    sam: user.sam || "",
    groupIds: [...ids],
    managerObjectId: user.managerObjectId || "",
    managerUpn: user.managerUpn || "",
    riskLevel: user.riskLevel || "",
    riskState: user.riskState || "",
  };
}

// Entra cloud SIDs are S-1-12-1 plus the four little-endian words of the object id.
export function objectIdFromEntraSid(sid: string | undefined): string {
  const parts = (sid || "").trim().split("-");
  if (parts.length !== 8 || parts[0] !== "S" || parts[1] !== "1" || parts[2] !== "12" || parts[3] !== "1") return "";
  const words: number[] = [];
  for (let index = 4; index < 8; index++) {
    if (!/^\d+$/.test(parts[index])) return "";
    const value = Number(parts[index]);
    if (!Number.isSafeInteger(value) || value > 0xffffffff) return "";
    words.push(value);
  }
  const bytes = Buffer.alloc(16);
  for (let index = 0; index < 4; index++) bytes.writeUInt32LE(words[index], index * 4);
  const hex = (value: number, width: number) => value.toString(16).padStart(width, "0");
  return `${hex(bytes.readUInt32LE(0), 8)}-${hex(bytes.readUInt16LE(4), 4)}-${hex(bytes.readUInt16LE(6), 4)}-${hex(bytes.readUInt16BE(8), 4)}-${bytes.subarray(10).toString("hex")}`;
}
