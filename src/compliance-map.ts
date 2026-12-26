/** Control mappings that this product's evidence supports. They are not a compliance certification. */
export type ControlMap = {
  framework: string;
  id: string;
  title: string;
  eventTypes: string[];
};

export const COMPLIANCE_MAP: ControlMap[] = [
  { framework: "NIST CSF 2.0", id: "PR.AA-05", title: "Access permissions are managed", eventTypes: ["jit.requested", "jit.approved", "jit.denied", "jit.expired", "jit.ended", "jit.revoked.risk", "exception.created", "exception.removed"] },
  { framework: "NIST CSF 2.0", id: "PR.DS-01", title: "Data at rest is protected", eventTypes: ["device.blocked", "device.allowed"] },
  { framework: "NIST CSF 2.0", id: "DE.CM-09", title: "Computing hardware is monitored", eventTypes: ["device.blocked", "device.allowed", "device.connected", "device.disconnected", "scan.clean", "scan.infected"] },
  { framework: "NIST SP 800-53 Rev 5", id: "MP-2", title: "Media access", eventTypes: ["device.blocked", "device.allowed", "jit.approved", "exception.created"] },
  { framework: "NIST SP 800-53 Rev 5", id: "MP-4", title: "Media storage", eventTypes: ["device.blocked", "storage.used"] },
  { framework: "NIST SP 800-53 Rev 5", id: "MP-7", title: "Media use", eventTypes: ["device.blocked", "device.allowed", "jit.approved", "jit.denied"] },
  { framework: "NIST SP 800-53 Rev 5", id: "AC-2", title: "Account management", eventTypes: ["jit.approved", "jit.denied", "jit.expired", "jit.revoked.risk", "access.review.started", "access.review.certified", "access.review.revoked"] },
  { framework: "NIST SP 800-53 Rev 5", id: "AU-9", title: "Protection of audit information", eventTypes: ["policy.updated", "admin.signin"] },
  { framework: "CIS Controls v8", id: "10.3", title: "Disable removable media when required", eventTypes: ["device.blocked", "device.allowed", "exception.created"] },
  { framework: "ISO/IEC 27001:2022 Annex A", id: "A.7.10", title: "Storage media", eventTypes: ["device.blocked", "device.allowed", "storage.used"] },
  { framework: "ISO/IEC 27001:2022 Annex A", id: "A.5.15", title: "Access control", eventTypes: ["jit.approved", "jit.denied", "exception.created", "access.review.certified"] },
  { framework: "SOC 2", id: "CC6.1", title: "Logical access", eventTypes: ["jit.approved", "jit.denied", "jit.expired", "exception.created", "device.blocked"] },
  { framework: "SOC 2", id: "CC6.7", title: "Restriction of removable media", eventTypes: ["device.blocked", "device.allowed", "exception.created"] },
  { framework: "SOC 2", id: "CC7.2", title: "Monitoring", eventTypes: ["device.blocked", "scan.clean", "scan.infected", "jit.revoked.risk"] },
];
