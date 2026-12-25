export const EVENT_LABELS: Record<string, string> = {
  "device.blocked": "USB device blocked",
  "device.allowed": "USB device allowed",
  "storage.used": "USB storage used",
  "jit.requested": "Temporary access requested",
  "jit.approved": "Temporary access approved",
  "jit.denied": "Temporary access denied",
  "jit.expired": "Temporary access expired",
  "jit.unlocked": "Offline unlock used",
  "policy.updated": "Policy updated",
  "directory.synced": "Directory synced",
  "directory.sync_failed": "Directory sync failed",
  "directory.sync_summary": "Directory sync daily summary",
  "directory.sync_corrected": "Directory sync correction",
  "endpoint.enrolled": "Computer enrolled",
  "endpoint.sync_requested": "Policy sync requested",
  "agent.update.requested": "Client update requested",
  "agent.update.succeeded": "Client update succeeded",
  "agent.update.failed": "Client update failed",
  "agent.update.rolled_back": "Client update rolled back",
  "agent.update.policy": "Client update policy changed",
  "admin.signin": "Administrator signed in",
  "token.created": "Enrollment token created",
  "token.revoked": "Enrollment token revoked",
  "scan.clean": "Scan clean",
  "scan.infected": "Scan infected",
  "scan.failed": "Scan failed",
  "scan.incomplete": "Scan incomplete",
  "scan.exempt": "Scan exempt",
  "dlp.block": "DLP blocked a file",
  "dlp.audit": "DLP recorded a file",
  "exception.created": "Exception created",
  "exception.updated": "Exception updated",
  "exception.removed": "Exception removed",
  "exception.expired": "Exception expired",
  "exception.scan_exempt": "Scan exemption recorded",
};

export function eventLabel(type: string): string {
  return EVENT_LABELS[type] || type.replace(/[._]/g, " ");
}

export function isUsbAccessEvent(type: string): boolean {
  return type.startsWith("device.") || type.startsWith("storage.") || type.startsWith("jit.");
}

export function eventOutcome(type: string, decision: string): { label: string; tone: "success" | "failure" | "allow" | "block" | "neutral" } {
  if (isUsbAccessEvent(type)) {
    if (decision === "allow" || decision === "write" || decision === "read") return { label: "Allow", tone: "allow" };
    if (decision === "block" || decision === "deny") return { label: "Block", tone: "block" };
  }
  if (decision === "block" || decision === "deny" || type.endsWith(".failed")) return { label: "Failure", tone: "failure" };
  if (decision === "allow" || decision === "audit" || decision === "pending") return { label: "Success", tone: "success" };
  return { label: decision || "Recorded", tone: "neutral" };
}

export const INVESTIGATION_TYPES = Object.entries(EVENT_LABELS).map(([value, label]) => ({ value, label }));
