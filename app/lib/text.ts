export function stamp(iso: string): string {
  const then = Date.parse(iso);
  if (!Number.isFinite(then)) return "unknown";
  const date = new Date(then);
  const local = new Intl.DateTimeFormat("en-GB", {
    year: "numeric", month: "short", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
    hour12: false, timeZone: "UTC", timeZoneName: "short",
  }).format(date);
  return local;
}

export function stampTitle(iso: string): string {
  const then = Date.parse(iso);
  if (!Number.isFinite(then)) return "";
  return `${new Date(then).toISOString()} (UTC)`;
}

export function ago(iso: string): string {
  return stamp(iso);
}

export function actionLabel(action: string): string {
  if (action === "allow") return "Allowed";
  if (action === "block") return "Blocked";
  if (action === "audit") return "Recorded";
  if (action === "pending") return "Waiting";
  return action || "Seen";
}

export function intuneLabel(state: string): string {
  if (state === "compliant") return "Intune compliant";
  if (state === "noncompliant") return "Intune, not compliant";
  if (state === "not_enrolled") return "Not in Intune";
  return "Intune unknown";
}

export function managementLabel(state: string): string {
  if (state === "compliant") return "Intune · compliant";
  if (state === "noncompliant") return "Intune · not compliant";
  if (state === "not_enrolled") return "Agent · not in Intune";
  return "Agent · Intune not checked yet";
}

export function sourceLabel(source: string): string {
  return source === "ad" ? "Active Directory" : "Entra";
}

export function policyMode(access: string): { id: "audit" | "allow" | "read" | "block"; label: string; detail: string } {
  if (access === "audit") return { id: "audit", label: "Dry-Run / Audit", detail: "USB drives are recorded. Nothing is blocked while you review activity." };
  if (access === "write") return { id: "allow", label: "Allow", detail: "People can read and write USB storage unless a rule or exception says otherwise." };
  if (access === "read") return { id: "read", label: "Read-Only", detail: "People can open files on a USB drive but cannot change them." };
  return { id: "block", label: "Block", detail: "USB storage stays blocked unless a group rule or exception allows it." };
}

export function scopeLabel(kind: string): string {
  if (kind === "groups") return "Selected groups";
  if (kind === "intune-enrolled") return "Intune enrolled only";
  if (kind === "intune-compliant") return "Intune compliant only";
  if (kind === "not-intune") return "Not in Intune";
  return "All computers";
}
