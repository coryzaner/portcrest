export type Action = "allow" | "block" | "audit";

export type SerialMatch = "exact" | "prefix";

export type USBRule = {
  id: string;
  action: Action;
  vendorId: string;
  productId: string;
  serial: string;
  class: string;
  comment: string;
  /** Prefix matches the start of the serial. Omitted means exact. */
  match?: SerialMatch;
  /** Storage allow/audit rules can mount read-only. */
  readOnly?: boolean;
};

export type ScopeKind = "all" | "groups" | "intune-enrolled" | "intune-compliant" | "not-intune";

export type StorageAccess = "block" | "read" | "write" | "audit";

export type StorageGroup = {
  id: string;
  groupId: string;
  access: "read" | "write";
};

export type ExceptionKind = "user" | "device" | "computer";
export type ExceptionAccess = "allow" | "read" | "deny";

/** A first-class exception. Allow means read and write. Scan exempt is only honored on a device exception. */
export type AccessException = {
  id: string;
  kind: ExceptionKind;
  access: ExceptionAccess;
  upn: string;
  sid: string;
  vendorId: string;
  productId: string;
  serial: string;
  limitGroupIds: string[];
  limitUsers: string[];
  endpointId: string;
  hostname: string;
  scanExempt: boolean;
  /** Admin-only. A device exception with this set can be used when encryption is required. */
  encryptionExempt: boolean;
  owner: string;
  reason: string;
  expiresAt: string;
  createdAt: string;
  expiryNoted: boolean;
};

export type CatalogEntry = {
  id: string;
  vendorId: string;
  productId: string;
  serial: string;
  class: string;
  comment: string;
};

export type ScanSettings = {
  maxSignatureAgeHours: number;
  yaraEnabled: boolean;
  yaraRules: string;
  /** When set, removable storage stays blocked until an open-source scan is clean. */
  forceBeforeMount: boolean;
};

export type ScanExceptionKind = "serial" | "sha256" | "path" | "user" | "group";

/** An audited bypass. Creating one is logged, and applying one is logged again. */
export type ScanException = {
  id: string;
  kind: ScanExceptionKind;
  serial: string;
  sha256: string;
  pathPattern: string;
  upn: string;
  groupId: string;
  owner: string;
  reason: string;
  expiresAt: string;
  createdAt: string;
};

export type DlpAction = "block" | "audit";
export type DlpKind = "purview-label" | "credit-card" | "password" | "private-key" | "aws-token" | "github-token" | "api-token" | "ssn" | "email" | "gcp-token" | "azure-token" | "gitlab-token" | "slack-token" | "stripe-token" | "jwt" | "db-connection" | "iban" | "passport" | "drivers-license" | "mrn" | "dob";

export type DlpRule = {
  id: string;
  kind: DlpKind;
  enabled: boolean;
  action: DlpAction;
  labelName: string;
  labelGuid: string;
  name: string;
};

export type EncryptedContainerAction = "block" | "audit" | "off";

export type DlpSettings = {
  enabled: boolean;
  rules: DlpRule[];
  encryptedContainers?: EncryptedContainerAction;
  secretsPack?: boolean;
  piiPack?: boolean;
  maxFileBytes?: number;
};

export type ForensicsSettings = {
  enabled: boolean;
  shadowCopy: boolean;
  maxFileBytes: number;
  retentionFiles: number;
  retentionBytes: number;
};

export type ApprovalRoute = "security" | "manager" | "manager-then-security";
export type UnknownRisk = "allow" | "readOnly" | "block";

export type RiskPolicy = {
  enabled: boolean;
  blockUserRiskAt: "high" | "medium";
  blockNoncompliantDevice: boolean;
  unknownRisk: UnknownRisk;
};

export type PostureAction = "off" | "block" | "read";

export type PostureSettings = {
  enabled: boolean;
  outdatedOs: PostureAction;
  outdatedAgent: PostureAction;
  missingAv: PostureAction;
  staleSignatures: PostureAction;
  missingEncryption: PostureAction;
  intuneNoncompliant: PostureAction;
  missingCriticalPatches?: PostureAction;
  missingImportantPatches?: PostureAction;
  criticalPatchOverdueDays?: number;
  rebootPending?: PostureAction;
};

export type PatchPostureFacts = {
  missingCriticalPatches: number;
  missingImportantPatches: number;
  oldestCriticalPatchDays: number;
  rebootPending: boolean;
};

export type ReviewSettings = {
  required: boolean;
  cadenceDays: 0 | 90 | 180 | 365;
  reviewerRole: string;
  owner: string;
};

export type InspectSettings = {
  magicBytes: "off" | "audit" | "block";
  authenticode: "off" | "audit" | "block";
  trustedPublishers: string[];
};

export type DynamicTarget = {
  enabled: boolean;
  matchMode: "all" | "any";
  hostnamePatterns: string[];
  ipCidrs: string[];
  osPatterns: string[];
  domainPatterns: string[];
  tags: string[];
  groupIds: string[];
};

export type DynamicRule = {
  id: string;
  name: string;
  priority: number;
  action: "allow" | "read_only" | "block";
  enabled: boolean;
  deviceType: "mass_storage" | "bluetooth" | "hid" | "audio" | "video" | "network" | "mtp_ptp" | "printer" | "smartcard" | "hub" | "any";
  namePattern: string;
  vendorPattern: string;
  productPattern: string;
  serialPattern: string;
  userPatterns: string[];
  groupIds: string[];
  hostnamePatterns: string[];
  ipCidrs: string[];
  tags: string[];
};

export type PolicyDocument = {
  usb: { defaultAction: Action; rules: USBRule[] };
  removable: { blockExecution: boolean; readOnly: boolean; requireEncryption: boolean; encryptionUnknown: "readOnly" | "block"; unencryptedAction?: "block" | "readOnly" };
  channels: {
    printer: Action;
    wifi: Action;
    bluetooth: Action;
    camera: Action;
    mtp: Action;
    keyboard: Action;
    usbNetwork: Action;
    vendor: Action;
    serial: Action;
    adb: Action;
  };
  storage: { defaultAccess: StorageAccess; groups: StorageGroup[] };
  exceptions: AccessException[];
  catalog: CatalogEntry[];
  scan: ScanSettings;
  scanExceptions: ScanException[];
  dlp: DlpSettings;
  scope: { kind: ScopeKind; groupIds: string[] };
  dynamicTarget?: DynamicTarget;
  dynamicRules?: DynamicRule[];
  jit: { enabled: boolean; maxMinutes: number; approverGroupId: string; approval: ApprovalRoute };
  risk: RiskPolicy;
  posture: PostureSettings;
  review: ReviewSettings;
  inspect: InspectSettings;
  compound: { conflict: "deny-overrides" | "priority"; rules: import("./compound.js").CompoundRule[] };
  forensics: ForensicsSettings;
};

export type Device = {
  vendorId: string;
  productId: string;
  serial: string;
  class: string;
  name?: string;
  instancePath?: string;
  mountPoint?: string;
  volumeId?: string;
  /** null or omitted means the agent could not tell. */
  encrypted?: boolean | null;
  baseline?: boolean;
};

export type Decision = {
  action: Action;
  ruleId: string;
  readOnly: boolean;
  noExec: boolean;
  reason: string;
  ruleName?: string;
};

export type IntuneState = "not_enrolled" | "compliant" | "noncompliant" | "unknown";

export type ManagementSource = "intune" | "agent";

export type EndpointFacts = {
  groupIds: string[];
  intune: IntuneState;
  hostname?: string;
  os?: string;
  osVersion?: string;
  domain?: string;
  ipAddresses?: string[];
  tags?: string[];
};

export type StoredPolicy = {
  id: string;
  tenantId: string;
  name: string;
  priority: number;
  version: number;
  updatedAt: string;
  document: PolicyDocument;
  archived?: boolean;
};

export type GrantView = {
  id: string;
  vendorId: string;
  productId: string;
  serial: string;
  class: string;
  expiresAt: string;
  reason?: string;
  subjectUpn?: string;
  subjectSid?: string;
  access?: "read" | "write";
};
