import { timingSafeEqual } from "node:crypto";
import { decideStorage } from "./access.js";
import { buildEvidencePack } from "./evidence.js";
import { executiveSummary } from "./executive.js";
import { investigationCsv } from "./investigations.js";
import { slackBlocks, teamsCard } from "./notify.js";
import { diffPolicies, POLICY_VERSION_KIND, publicVersion, versionRecordId, type PolicyVersionRecord } from "./policy-history.js";
import {
  assignmentId, getAssignment, hasPermission, isBuiltinRole, listAssignments, membershipRoleFor, missingPermissionMessage,
  normalizeScope, publicAssignment, resolveAccess, ROLE_ASSIGNMENT_KIND, scopeAllows, scopeDeniedMessage,
  type BuiltinRole, type Permission, type RoleAssignment, type ScopeTarget,
} from "./rbac.js";
import {
  channelKind, deliverChannel, isNotifyEvent, keepSecret, NOTIFY_CHANNEL_KIND, NOTIFY_DELIVERY_KIND, NOTIFY_EVENTS,
  publicChannel, type NotifyChannel, type NotifyEvent, type NotifyPayload, type NotifyTransport,
} from "./notifications.js";
import { validateWebhookUrl } from "./webhook-guard.js";
import { createLimiter } from "./limit.js";
import { effectiveAccess } from "./posture.js";
import { allowedTenants, type ConsoleRole } from "./auth.js";
import { GENESIS, seal, type ChainBody, type VerifyResult } from "./chain.js";
import { cachedChainStatus, resetChainCache, signCheckpoint, verifyTenantChain } from "./chain-cache.js";
import { DLP_TYPES, SCAN_TYPES } from "./event-query.js";
import { matchingGroupIds, adMode, resolveAdBind, type AdBind } from "./ad.js";
import {
  adBadge, bindFromStored, clamavBadge, defenderBadge, intuneBadge, microsoftBadge, publicAdConnector, purviewBadge, siemBadge, windowsIdentitySummary,
  type AdConnectorRecord,
} from "./connectors.js";
import { graphMode, memberOfGroup, syncDirectory, type GraphMode } from "./graph.js";
import {
  PURVIEW_GRAPH_PERMISSION,
  fetchPurviewLabels,
  mergePurviewLabels,
  normalizeCustomLabel,
  purviewMode,
  samplePurviewLabels,
  unconfiguredPurviewSnapshot,
  type PurviewLabel,
  type PurviewSnapshot,
} from "./purview.js";
import { groupsForIdentity, resolveIdentity } from "./identity.js";
import { isSampleDirectory } from "./seed.js";
import { minutesFromNow, newId, newToken, nowIso, sha256 } from "./ids.js";
import { adChecklist, devicePreview, entraChecklist, userPreview } from "./onboarding.js";
import { ASSIGNED_ONLY_GROUP, canonicalId, completePolicy, emptyPolicy, resolvePolicy, resolvePolicyWithReason, ruleCovers, scanExceptionError, templateById, templates, validateDocument } from "./policy.js";
import { bumpCoalesce, canCoalesce, clampRetention, coalesceKey, coalesceWindowSec, dayOf, endpointMaxPerMin, peopleLabel, retentionDays, withinWindow } from "./event-scale.js";
import { observedClientIp, parseIp } from "./cidr.js";
import { resolveNames } from "./activity-label.js";
import { reportCsv, summarize } from "./reports.js";
import { peopleWithAccess, planRevocation, reviewClock, type Campaign, type ReviewDraft } from "./review.js";
import { backoffMs, deliverDestination, deliverSiem, deliveryState, destinationKind, liveSiemTransport, publicDestination, siemEnabled, siemFormat, toSiem, type PublicSiemDestination, type SiemDestination, type SiemJob, type SiemTransport } from "./siem.js";
import { RecordConflict, type DirectorySnapshot, type Endpoint, type EnrollToken, type Grant, type Store, type StoredEvent, type StoredPolicy, type Tenant } from "./store.js";
import type { AccessException, Device, DlpSettings, PolicyDocument } from "./types.js";
import { issueToken, verifyToken } from "./unlock.js";
import { issueBreakGlass, verifyBreakGlass } from "./breakglass.js";
import { hashPin, publicPinState, verifyPin } from "./pin.js";
import { csvCell } from "./csv.js";
import { loadProduct } from "./product.js";
import { publicKeyRaw, signCanonical } from "./signing.js";
import { computeDirectoryStatus, directoryChecklistDone, directoryConfigured } from "./directory-status.js";
import { coverageCsv, coverageReport } from "./coverage.js";
import { archivePolicyOf, canonicalMachineEndpoint, duplicateMachineEndpoints, fleetMetrics, heartbeatAge, liveEndpoints, shouldAutoArchive, versionDrift } from "./fleet.js";
import { deviceTypeCsv, deviceTypeReportFromStats } from "./device-types.js";
import { gpoStartupScript, intuneDetectionScript, intuneInstallScript, safeGatewayUrl, winrmPushScript } from "./agent-push.js";
import { applyPatch, bearerToken, groupFromBody, scimResourceTypes, scimSchemas, scimList, serviceProviderConfig, userFromBody, type ScimGroup, type ScimUser } from "./scim.js";
import { discoverOidc, emptyOidc, emptySaml, hashScimToken, mintScimToken, normalizeRoleMaps, publicOidc, publicSaml, publicScimToken, type OidcConfig, type SamlConfig, type ScimTokenRecord } from "./sso.js";
import { DateRangeError } from "./date-range.js";
import { listConsoleUsers as collectConsoleUsers, type ConsoleUser } from "./users.js";
import { emptyStateCounts, endpointState, endpointStateLabel } from "./endpoint-state.js";
import {
  PATCH_EXEC_KIND, PATCH_INVENTORY_KIND, PATCH_JOB_KIND, PATCH_PACKAGE_KIND, PATCH_RESULT_KIND, PATCH_SETTINGS_KIND,
  assertWingetId, defaultPatchSettings, fleetPatchOverview, inMaintenanceWindow, inventoryCsv, normalizeInventory,
  packageExtension, packageFileName, parseInstallArgv, patchPostureFlags, softwareInventoryRows, successExitCodes,
  type MaintenanceWindow, type PatchInventory, type PatchInventoryInput, type PatchJob, type PatchJobTarget, type PatchPackage, type PatchSettings,
} from "./patches.js";
import { deletePackageBytes, getPackageBytes, hmacSecret, openPackageFile, packageDownloadUrl, patchBackend, patchMaxBytes, patchPackageDir, patchStorageStatus, putPackageBytes, sha256Buffer as sha256Package, streamPackageResponse } from "./patch-storage.js";
import { decryptSecret, encryptSecret, fetchVendorInstaller, fetchVendorPage, looksLikeInstaller, publicProxySettings, secretKey, testUpstreamProxy, validateProxyBase, type PatchProxySettings } from "./patch-proxy.js";
import {
  PACKAGE_LIBRARY, assertCatalogId, catalogEntry, catalogHostnames, catalogInstallCounts, extractOfficialInstallerUrl,
  type PackageLibraryEntry,
} from "./patch-catalog.js";
import { policyFingerprint, syncStatus } from "./sync.js";
import { buildUpdateManifest, normalizeUpdateStatus, publicUpdateLabel, readUpdateBinary, signUpdateManifest, type SignedUpdateManifest } from "./updates.js";
import { filterUsage, topUsers, usageCsv, type UsageRow } from "./usage.js";
import { dlpCsv, dlpEvents, insights, sanitizeSensitiveDetail, scanBoard, type ScanException } from "./wave2.js";
import {
  SignatureError, CLAMAV_FALLBACK_URLS, agentNotices, allowInsecureSignatureHttp, downloadSignature, downloadWithFreshclam, engineOf, extensionAllowed, fileNameFromUrl,
  freshclamBinary, isDemoOrganization, listSignatureRecords, officialSignatureUrl, readBundleFile, removeBundleFile, safeFileName, sha256Buffer, signatureBoard,
  signatureMaxBytes, simulatedBundle, validateSignatureUrl, verifyChecksum, writeBundleFile, SIGNATURE_KIND,
  type SignatureEngine, type SignatureRecord, type SignatureSource, type SignatureTransport,
} from "./signatures.js";

export class ServiceError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export type Actor = { label: string; kind: "person" | "key"; memberId: string; email?: string; upn?: string; sid?: string; stage: "preview" | "production"; role?: ConsoleRole };

type ExceptionInput = {
  kind?: "user" | "device" | "computer";
  access?: "allow" | "read" | "deny";
  upn?: string;
  sid?: string;
  vendorId?: string;
  productId?: string;
  serial?: string;
  limitGroupIds?: string[];
  limitUsers?: string[];
  endpointId?: string;
  hostname?: string;
  scanExempt?: boolean;
  encryptionExempt?: boolean;
  owner?: string;
  reason?: string;
  expiresAt?: string;
  noExpiry?: boolean;
};

const AGENT_TOKEN_MS = 12 * 3600 * 1000;
const notifyTestLimiter = createLimiter(5, 60_000);
let notifyTransport: NotifyTransport | null = null;

export function setNotifyTransport(transport: NotifyTransport | null) {
  notifyTransport = transport;
}

const clip = (value: string, max: number) => (value || "").trim().slice(0, max);

export class Service {
  constructor(private store: Store) {}

  requireTenant(id: string): Tenant {
    const tenant = this.store.getTenant(id);
    if (!tenant) throw new ServiceError(404, "That organization was not found.");
    return tenant;
  }

  createTenant(name: string, actor: Actor): Tenant {
    const clean = clip(name, 80);
    if (!clean) throw new ServiceError(400, "Give the organization a name.");
    if (this.store.listTenants().length >= 100) throw new ServiceError(400, "This server already has 100 organizations.");
    const tenant: Tenant = { id: newId("ten"), name: clean, createdAt: nowIso(), entraTenantId: "", adBaseDn: "", setupDismissed: false };
    this.store.insertTenant(tenant);
    const document = emptyPolicy();
    const baseline = {
      id: newId("pol"), tenantId: tenant.id, name: "Office baseline", priority: 100, version: 1, updatedAt: nowIso(), document,
    };
    this.writePolicy(baseline, actor.label, "Created the office baseline", true);
    if (actor.memberId) this.store.insertMembership({ id: newId("mem"), tenantId: tenant.id, memberId: actor.memberId, role: "admin" });
    this.audit(tenant.id, "", "policy.updated", "allow", actor.label, "Created the office baseline", {}, deviceBlank());
    return tenant;
  }

  updateTenant(id: string, patch: { name?: string; entraTenantId?: string; adBaseDn?: string; setupDismissed?: boolean }) {
    const tenant = this.requireTenant(id);
    if (patch.name !== undefined) {
      const name = clip(patch.name, 80);
      if (!name) throw new ServiceError(400, "Give the organization a name.");
      tenant.name = name;
    }
    if (patch.entraTenantId !== undefined) {
      const value = clip(patch.entraTenantId, 80);
      if (value === "organizations" || (value && !allowedTenants().has(value) && !isSampleDirectory(value) && !(allowedTenants().size === 0 && /^[0-9a-fA-F-]{36}$/.test(value)))) {
        throw new ServiceError(400, "Directory sync can only use a Microsoft tenant configured for this server.");
      }
      if (value && !/^[0-9a-zA-Z-]{1,80}$/.test(value)) {
        throw new ServiceError(400, "The Microsoft tenant ID should be the directory ID from the Entra admin center.");
      }
      tenant.entraTenantId = value;
    }
    if (patch.adBaseDn !== undefined) {
      const value = clip(patch.adBaseDn, 200);
      if (value && (!/^[A-Za-z0-9=, \-_.]+$/.test(value) || !/(^|,)(DC|OU|CN)=/i.test(value))) {
        throw new ServiceError(400, "The Active Directory base DN looks like DC=corp,DC=example.");
      }
      tenant.adBaseDn = value;
    }
    if (patch.setupDismissed !== undefined) tenant.setupDismissed = patch.setupDismissed;
    this.store.updateTenant(tenant);
    return tenant;
  }

  applyEntraConsent(tenantId: string, entraTenantId: string, actor: Actor) {
    this.assertNotAuditor(actor);
    const value = clip(entraTenantId, 80);
    if (!/^[0-9a-fA-F-]{36}$/.test(value)) throw new ServiceError(400, "Microsoft did not return a directory ID.");
    if (allowedTenants().size > 0 && !allowedTenants().has(value) && !isSampleDirectory(value)) {
      throw new ServiceError(400, "That Microsoft directory is not on this server's allowlist.");
    }
    const tenant = this.updateTenant(tenantId, { entraTenantId: value });
    this.audit(tenantId, "", "directory.entra_consented", "allow", actor.label, `Saved Entra directory ${value} after admin consent`, {}, deviceBlank());
    return tenant;
  }

  home(tenantId: string, stage: "preview" | "production" = process.env.USBC_STAGE === "production" ? "production" : "preview") {
    const tenant = this.requireTenant(tenantId);
    this.maintainFleet(tenantId);
    const endpoints = liveEndpoints(this.store.listEndpoints(tenantId));
    const devices = this.store.listDevices(tenantId);
    const chain = this.chainStatus(tenantId);
    const onlineCutoff = Date.now() - 15 * 60_000;
    const tokens = this.store.listTokens(tenantId);
    const realComputer = endpoints.some((row) => !row.sample);
    const fleet = this.fleetView(tenantId);
    const directory = this.directoryStatus(tenantId, stage);
    const stateCounts = this.endpointStateCounts(tenantId);
    return {
      tenant: publicTenant(tenant),
      setupDismissed: tenant.setupDismissed,
      directory,
      endpointStates: stateCounts,
      checklist: [
        { id: "policy", label: "Choose what happens when someone plugs in a USB drive", done: this.store.listPolicies(tenantId).length > 0, href: "/policy" },
        { id: "computer", label: "Create an enrollment token and install the agent", done: tokens.length > 0 || realComputer, href: "/setup" },
        { id: "directory", label: "Connect Entra or Active Directory if you want rules by group", done: directoryChecklistDone(directory), href: "/connectors" },
      ],
      counts: {
        computers: endpoints.length,
        online: endpoints.filter((row) => Date.parse(row.lastSeenAt) >= onlineCutoff).length,
        devices: devices.length,
        blocked: this.store.countEvents(tenantId, { blocked: true }),
        waiting: fleet.pendingJit,
        activeJit: fleet.activeJit,
        agentsBehind: fleet.agentsBehind,
        activeEndpoints: fleet.activeEndpoints,
      },
      chain,
      recent: this.store.recentEvents(tenantId, 24).map((event) => {
        const names = resolveNames(event, this.store.listPolicies(tenantId));
        return publicEvent({ ...event, policyId: names.policyId, policyName: names.policyName, ruleName: names.ruleName });
      }),
      operations: this.operationsDashboard(tenantId),
    };
  }

  operationsDashboard(tenantId: string) {
    this.requireTenant(tenantId);
    this.maintainFleet(tenantId);
    const endpoints = liveEndpoints(this.store.listEndpoints(tenantId));
    const snapshot = this.store.getDirectory(tenantId);
    const coverage = coverageReport(endpoints, snapshot);
    const now = Date.now();
    const latest = loadProduct().version;
    const fleet = this.fleetView(tenantId);
    const day = 24 * 3600_000;
    const health = {
      online: endpoints.filter((row) => now - Date.parse(row.lastSeenAt) < 15 * 60_000).length,
      stale: endpoints.filter((row) => now - Date.parse(row.lastSeenAt) >= day).length,
      offline: endpoints.filter((row) => now - Date.parse(row.lastSeenAt) >= 7 * day).length,
    };
    const drift = fleet.agentsBehind;
    const detectionsSince = (days: number) => this.store.countEvents(tenantId, { typePrefixes: ["scan.", "dlp."], fromMs: now - days * day });
    return {
      coverage,
      health,
      drift,
      latestVersion: latest,
      blocksByClass: this.store.blocksByClass(tenantId),
      detections7d: detectionsSince(7),
      detections30d: detectionsSince(30),
      fleet,
    };
  }

  coverageView(tenantId: string) {
    this.maintainFleet(tenantId);
    return coverageReport(liveEndpoints(this.store.listEndpoints(tenantId)), this.store.getDirectory(tenantId));
  }

  coverageCsv(tenantId: string) {
    return coverageCsv(this.coverageView(tenantId));
  }

  deviceTypeView(tenantId: string, classFilter = "") {
    return deviceTypeReportFromStats(this.store.listDevices(tenantId), this.store.deviceEventStats(tenantId), classFilter);
  }

  deviceTypeCsv(tenantId: string, classFilter = "") {
    return deviceTypeCsv(this.deviceTypeView(tenantId, classFilter));
  }

  pushAgentBundle(tenantId: string, hostnames: string[], origin: string) {
    this.requireTenant(tenantId);
    let gateway = "https://portcrest.example.com";
    try {
      gateway = safeGatewayUrl(origin || gateway);
    } catch (error) {
      throw new ServiceError(400, error instanceof Error ? error.message : "The server URL is not allowed.");
    }
    const setupUrl = `${gateway}/downloads/PortCrest-Setup.exe`;
    return {
      hostnames,
      intune: { detection: intuneDetectionScript(), install: intuneInstallScript({ gateway, tokenHint: "<enrollment-token>" }) },
      ad: { gpo: gpoStartupScript({ gateway, setupUrl }), winrm: winrmPushScript({ hostnames, gateway, setupUrl }) },
    };
  }

  endpoints(tenantId: string) {
    this.requireTenant(tenantId);
    this.maintainFleet(tenantId);
    const onlineCutoff = Date.now() - 15 * 60_000;
    const latestAgentVersion = loadProduct().version;
    const now = Date.now();
    return this.store.listEndpoints(tenantId).map((row) => {
      const age = heartbeatAge(row.lastSeenAt, now);
      const drift = versionDrift(row.agentVersion, latestAgentVersion);
      const expected = this.expectedPolicy(row);
      return {
        id: row.id,
        hostname: row.hostname,
        os: row.os,
        osVersion: row.osVersion,
        agentVersion: row.agentVersion,
        trayVersion: row.trayVersion || "",
        latestAgentVersion,
        desiredVersion: row.desiredVersion || "",
        updateError: row.updateError || "",
        updateRequestedAt: row.updateRequestedAt || "",
        lastUpdatedAt: row.lastUpdatedAt || "",
        updateStatus: publicUpdateLabel({ agentVersion: row.agentVersion, trayVersion: row.trayVersion, targetVersion: latestAgentVersion, updateStatus: row.updateStatus }),
        lastSeenAt: row.lastSeenAt,
        online: Date.parse(row.lastSeenAt) >= onlineCutoff,
        intune: row.intune,
        management: row.intune === "compliant" || row.intune === "noncompliant" ? "intune" as const : "agent" as const,
        groupIds: row.groupIds,
        sample: row.sample,
        entraDeviceId: row.entraDeviceId,
        consoleUser: row.consoleUser || "",
        scanner: row.scanner || "",
        revoked: Boolean(row.revokedAt),
        archived: Boolean(row.archivedAt),
        archivedAt: row.archivedAt || "",
        machineId: row.machineId || "",
        heartbeatAge: age.label,
        heartbeatStale: age.stale,
        versionBehind: drift.behind,
        versionLabel: drift.label,
        appliedPolicyVersion: row.appliedPolicyVersion || 0,
        appliedPolicyHash: row.appliedPolicyHash || "",
        expectedPolicyVersion: expected.version,
        expectedPolicyHash: expected.hash,
        expectedPolicyId: expected.policyId,
        assignedPolicyId: row.assignedPolicyId || "",
        tags: row.tags || [],
        clientIp: row.clientIp || "",
        reportedDomain: row.reportedDomain || "",
        policySource: expected.source,
        policyMatch: expected.matched,
        expectedPolicyName: expected.policyName,
        ipAddresses: row.ipAddresses || [],
        assignedPolicyVersion: expected.version,
        assignedPolicyHash: expected.hash,
        lastSyncAt: row.lastSyncAt || "",
        syncRequestedAt: row.syncRequestedAt || "",
        syncGeneration: row.syncGeneration || 0,
        applyError: row.applyError || "",
        state: endpointState({ ...row, assignedPolicyVersion: expected.version, assignedPolicyHash: expected.hash }, expected.hash),
        stateLabel: endpointStateLabel(endpointState({ ...row, assignedPolicyVersion: expected.version, assignedPolicyHash: expected.hash }, expected.hash), row),
        syncStatus: syncStatus(row, expected.hash),
      };
    }).sort((a, b) => a.hostname.localeCompare(b.hostname));
  }

  devices(tenantId: string) {
    this.requireTenant(tenantId);
    const names = new Map(this.store.listEndpoints(tenantId).map((row) => [row.id, row.hostname]));
    return this.store.listDevices(tenantId).map((row) => ({ ...row, hostname: names.get(row.endpointId) || "Unknown computer" }));
  }

  policies(tenantId: string) {
    this.requireTenant(tenantId);
    return {
      policies: this.store.listPolicies(tenantId).sort((a, b) => a.priority - b.priority),
      templates: templates().map(({ id, name, plain }) => ({ id, name, plain })),
    };
  }

  savePolicy(tenantId: string, policyId: string, input: { name?: string; document?: PolicyDocument; priority?: number }, actor: Actor) {
    this.assertNotAuditor(actor);
    this.requirePermission(tenantId, actor, "policy:write", this.scopeTargetForPolicy(tenantId, policyId));
    const policy = this.ownedPolicy(tenantId, policyId);
    if (input.name !== undefined) policy.name = clip(input.name, 80) || policy.name;
    if (input.priority !== undefined) policy.priority = Math.max(1, Math.min(1000, Math.round(input.priority)));
    const beforeExceptions = completePolicy(policy.document).exceptions;
    if (input.document) {
      const document = completePolicy(input.document);
      const problem = validateDocument(document);
      if (problem) throw new ServiceError(400, problem);
      const previous = policy.document.jit.approverGroupId || "";
      const next = document.jit.approverGroupId || "";
      if (previous !== next && actor.role === "approver") throw new ServiceError(403, "Only an administrator can change the approvers group.");
      if (actor.role === "approver") {
        const priorExempt = new Set(beforeExceptions.filter((item) => item.encryptionExempt).map((item) => item.id));
        if (document.exceptions.some((item) => item.encryptionExempt && !priorExempt.has(item.id))) {
          throw new ServiceError(403, "Only an administrator can exempt a drive from encryption.");
        }
      }
      policy.document = document;
    }
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `Updated ${policy.name}`);
    this.audit(tenantId, "", "policy.updated", "allow", actor.label, `Updated ${policy.name}`, {}, deviceBlank());
    this.emitNotify(tenantId, "policy.updated", `Updated ${policy.name}`, { policyId: policy.id, version: policy.version });
    if (input.document) this.noteExceptionChanges(tenantId, beforeExceptions, policy.document.exceptions, actor.label);
    return policy;
  }

  applyTemplate(tenantId: string, policyId: string, templateId: string, actor: Actor) {
    this.assertNotAuditor(actor);
    const template = templateById(templateId);
    if (!template) throw new ServiceError(404, "That template was not found.");
    const policy = this.ownedPolicy(tenantId, policyId);
    const current = completePolicy(policy.document);
    const document = completePolicy(template.document);
    document.usb.rules = current.usb.rules;
    document.scope = current.scope;
    document.jit = current.jit;
    document.exceptions = current.exceptions;
    document.storage.groups = current.storage.groups;
    document.catalog = current.catalog;
    document.scan = current.scan;
    document.scanExceptions = current.scanExceptions;
    document.dlp = current.dlp;
    policy.document = document;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `Applied the template “${template.name}” to ${policy.name}`);
    this.audit(tenantId, "", "policy.updated", "allow", actor.label, `Applied the template “${template.name}” to ${policy.name}`, {}, deviceBlank());
    this.emitNotify(tenantId, "policy.updated", `Applied a template to ${policy.name}`, { policyId: policy.id, version: policy.version });
    return policy;
  }

  addRule(tenantId: string, policyId: string, input: { vendorId?: string; productId?: string; serial?: string; className?: string; comment?: string; action?: "allow" | "block" }, actor: Actor): { policy: StoredPolicy; already: boolean } {
    this.assertNotAuditor(actor);
    const className = clip(input.className || "", 32).toLowerCase();
    if (className === "storage" || className === "volume") return this.addException(tenantId, policyId, { kind: "device", access: "allow", vendorId: input.vendorId, productId: input.productId, serial: input.serial, reason: input.comment || "Drive exception", owner: actor.label }, actor);
    const policy = this.ownedPolicy(tenantId, policyId);
    const rule = {
      id: newId("rule"),
      action: input.action || "allow" as const,
      vendorId: clip(input.vendorId || "", 8),
      productId: clip(input.productId || "", 8),
      serial: clip(input.serial || "", 128),
      class: clip(input.className || "", 32).toLowerCase(),
      comment: clip(input.comment || "", 120),
    };
    if (policy.document.usb.rules.some((existing) => ruleCovers(existing, rule))) {
      return { policy, already: true };
    }
    const document = completePolicy({ ...policy.document, usb: { ...policy.document.usb, rules: [...policy.document.usb.rules, rule] } });
    const problem = validateDocument(document);
    if (problem) throw new ServiceError(400, problem);
    policy.document = document;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `Added ${rule.comment || "a device"} to ${policy.name}`);
    this.audit(tenantId, "", "policy.updated", "allow", actor.label, `Added ${rule.comment || "a device"} to ${policy.name}`, { ruleId: rule.id }, {
      vendorId: rule.vendorId, productId: rule.productId, serial: rule.serial, class: rule.class, name: rule.comment,
    });
    return { policy, already: false };
  }

  deleteRule(tenantId: string, policyId: string, ruleId: string, actor: Actor) {
    this.assertNotAuditor(actor);
    const policy = this.ownedPolicy(tenantId, policyId);
    policy.document = { ...policy.document, usb: { ...policy.document.usb, rules: policy.document.usb.rules.filter((rule) => rule.id !== ruleId) } };
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, "Removed a device from the policy");
    this.audit(tenantId, "", "policy.updated", "allow", actor.label, "Removed a device from the policy", { ruleId }, deviceBlank());
    return policy;
  }

  quickDeviceAction(tenantId: string, input: { vendorId?: string; productId?: string; serial?: string; className?: string; name?: string; action?: string }, actor: Actor) {
    this.assertNotAuditor(actor);
    const action = this.requireQuickAction(input.action);
    const className = String(input.className || "storage").toLowerCase();
    const policyId = this.baselinePolicy(tenantId).id;
    if (className === "storage" || className === "volume") {
      const policy = this.ownedPolicy(tenantId, policyId);
      const document = completePolicy(policy.document);
      const vendor = String(input.vendorId || "");
      const product = String(input.productId || "");
      const serial = String(input.serial || "");
      const existing = document.exceptions.find((item) => item.kind === "device" && item.vendorId.toLowerCase() === vendor.toLowerCase() && item.productId.toLowerCase() === product.toLowerCase() && item.serial === serial);
      const access = action === "block" ? "deny" : "allow";
      if (existing) {
        existing.access = access;
        existing.reason = action === "block" ? "Blocked from the console" : "Allowed from the console";
        return { action, already: false, policyId: this.savePolicy(tenantId, policyId, { document }, actor).id };
      }
      const added = this.addException(tenantId, policyId, {
        kind: "device", access, vendorId: vendor, productId: product, serial,
        reason: String(input.name || (action === "block" ? "Blocked from the console" : "Allowed from the console")),
        owner: actor.label,
      }, actor);
      return { action, already: added.already, policyId: added.policy.id };
    }
    const policy = this.ownedPolicy(tenantId, policyId);
    const document = completePolicy(policy.document);
    const vendor = String(input.vendorId || "");
    const product = String(input.productId || "");
    const serial = String(input.serial || "");
    document.usb.rules = document.usb.rules.filter((rule) => !samePeripheral(rule, { vendorId: vendor, productId: product, serial, className }));
    const saved = this.savePolicy(tenantId, policyId, { document }, actor);
    const added = this.addRule(tenantId, saved.id, {
      vendorId: vendor,
      productId: product,
      serial,
      className,
      comment: String(input.name || (action === "block" ? "Blocked from the console" : "Allowed from the console")),
      action,
    }, actor);
    return { action, already: added.already, policyId: added.policy.id };
  }

  quickPolicyAccess(tenantId: string, policyId: string, action: string, actor: Actor) {
    this.assertNotAuditor(actor);
    const wanted = this.requireQuickAction(action);
    const policy = this.ownedPolicy(tenantId, policyId);
    const document = completePolicy(policy.document);
    document.storage.defaultAccess = wanted === "block" ? "block" : "write";
    return this.savePolicy(tenantId, policyId, { document }, actor);
  }

  quickEndpointAccess(tenantId: string, endpointId: string, action: string, actor: Actor) {
    this.assertNotAuditor(actor);
    const wanted = this.requireQuickAction(action) === "block" ? "block" : "write";
    const name = wanted === "block" ? "Block USB storage" : "Allow USB storage";
    let policy = this.store.listPolicies(tenantId).find((row) => isAssignedOnlyQuickPolicy(row, name, wanted));
    if (!policy) {
      policy = this.createPolicy(tenantId, name, actor);
      const document = completePolicy(policy.document);
      document.scope = { kind: "groups", groupIds: [ASSIGNED_ONLY_GROUP] };
      document.storage.defaultAccess = wanted;
      policy = this.savePolicy(tenantId, policy.id, { document, priority: wanted === "block" ? 20 : 80 }, actor);
    }
    return this.assignEndpointPolicy(tenantId, endpointId, policy.id, actor);
  }

  private requireQuickAction(action: string | undefined): "allow" | "block" {
    if (action === "allow" || action === "block") return action;
    throw new ServiceError(400, "Choose Allow or Block.");
  }

  createPolicy(tenantId: string, name: string, actor: Actor, input: { document?: PolicyDocument; priority?: number } = {}) {
    this.assertNotAuditor(actor);
    this.requireTenant(tenantId);
    if (this.store.listPolicies(tenantId).length >= 30) throw new ServiceError(400, "This organization already has 30 policies.");
    const document = input.document ? completePolicy(input.document) : emptyPolicy();
    if (!input.document) {
      document.scope = { kind: "all", groupIds: [] };
      try {
        const baseline = this.baselinePolicy(tenantId);
        if (baseline.document.jit.approverGroupId) document.jit.approverGroupId = baseline.document.jit.approverGroupId;
      } catch {
        // The first policy in an empty organization has no baseline to copy.
      }
    }
    const problem = validateDocument(document);
    if (problem) throw new ServiceError(400, problem);
    const priority = input.priority !== undefined ? Math.max(1, Math.min(1000, Math.round(input.priority))) : 100;
    const row: StoredPolicy = {
      id: newId("pol"), tenantId, name: clip(name, 80) || "Group policy", priority, version: 1, updatedAt: nowIso(), document,
    };
    this.writePolicy(row, actor.label, `Created ${row.name}`, true);
    this.audit(tenantId, "", "policy.updated", "allow", actor.label, `Created ${row.name}`, {}, deviceBlank());
    this.emitNotify(tenantId, "policy.updated", `Created ${row.name}`, { policyId: row.id, version: row.version });
    return row;
  }

  baselinePolicy(tenantId: string): StoredPolicy {
    const policies = this.store.listPolicies(tenantId).filter((item) => !item.archived);
    const broad = policies.filter((item) => item.document.scope.kind === "all");
    const pool = broad.length ? broad : policies;
    const chosen = [...pool].sort((a, b) => b.priority - a.priority)[0];
    if (!chosen) throw new ServiceError(404, "Create a policy first.");
    return chosen;
  }

  activePolicies(tenantId: string): StoredPolicy[] {
    this.requireTenant(tenantId);
    return this.store.listPolicies(tenantId).filter((policy) => !policy.archived).sort((a, b) => a.priority - b.priority);
  }

  createToken(tenantId: string, label: string, ttlMs = 7 * 24 * 3600_000, actor?: Actor) {
    this.requireTenant(tenantId);
    const raw = newToken("usbc_enroll");
    const ttl = Math.max(15 * 60_000, Math.min(ttlMs, 7 * 24 * 3600_000));
    const row: EnrollToken = {
      id: newId("tok"), tenantId, tokenHash: sha256(raw), label: clip(label, 80) || "Enrollment",
      createdAt: nowIso(), expiresAt: new Date(Date.now() + ttl).toISOString(), usedAt: "",
      createdBy: actor?.label || "", revokedAt: "",
    };
    this.store.insertToken(row);
    if (actor) this.audit(tenantId, "", "token.created", "allow", actor.label, `Created enrollment token ${row.label} lasting ${Math.round(ttl / 3600_000)} hours`, {}, deviceBlank());
    return { token: raw, expiresAt: row.expiresAt, label: row.label, id: row.id, ttlMs: ttl };
  }

  listTokens(tenantId: string) {
    this.requireTenant(tenantId);
    return this.store.listTokens(tenantId).map((row) => ({
      id: row.id, label: row.label, createdAt: row.createdAt, expiresAt: row.expiresAt, usedAt: row.usedAt, createdBy: row.createdBy || "", revokedAt: row.revokedAt || "",
      unused: !row.usedAt && !row.revokedAt && Date.parse(row.expiresAt) > Date.now(),
    }));
  }

  revokeToken(tenantId: string, tokenId: string, actor: Actor) {
    this.assertAdmin(actor);
    const row = this.store.listTokens(tenantId).find((item) => item.id === tokenId);
    if (!row) throw new ServiceError(404, "That enrollment token was not found.");
    if (row.usedAt) throw new ServiceError(400, "That enrollment token was already used.");
    row.revokedAt = nowIso();
    this.store.updateToken(row);
    this.audit(tenantId, "", "token.revoked", "block", actor.label, `Revoked unused enrollment token ${row.label}`, {}, deviceBlank());
    return { id: row.id, revokedAt: row.revokedAt };
  }

  directoryStatus(tenantId: string, stage: "preview" | "production") {
    const tenant = this.requireTenant(tenantId);
    const last = this.store.listRecords(tenantId, "directory-sync")[0]?.json as { error?: string } | undefined;
    return computeDirectoryStatus({ tenant, snapshot: this.store.getDirectory(tenantId), stage, lastError: last?.error || "", adBind: this.adBind(tenantId) });
  }

  endpointStateCounts(tenantId: string) {
    const counts = emptyStateCounts();
    for (const row of this.endpoints(tenantId)) {
      if (row.revoked || row.archived) continue;
      counts[row.state] += 1;
    }
    return counts;
  }

  fleetView(tenantId: string) {
    this.requireTenant(tenantId);
    this.maintainFleet(tenantId);
    return fleetMetrics({
      endpoints: this.store.listEndpoints(tenantId),
      grants: this.store.listGrants(tenantId),
      latestVersion: loadProduct().version,
    });
  }

  archiveSettings(tenantId: string) {
    return archivePolicyOf(this.requireTenant(tenantId));
  }

  setArchiveSettings(tenantId: string, input: { autoArchiveRevoked?: boolean; autoArchiveStaleDays?: number }, actor: Actor) {
    this.assertFleetAdmin(actor);
    const tenant = this.requireTenant(tenantId);
    if (typeof input.autoArchiveRevoked === "boolean") tenant.autoArchiveRevoked = input.autoArchiveRevoked;
    if (input.autoArchiveStaleDays !== undefined) {
      const days = Number(input.autoArchiveStaleDays);
      if (!Number.isFinite(days) || days < 0 || days > 3650) throw new ServiceError(400, "Stale archive days must be between 0 and 3650.");
      tenant.autoArchiveStaleDays = Math.round(days);
    }
    this.store.updateTenant(tenant);
    this.maintainFleet(tenantId);
    const policy = archivePolicyOf(tenant);
    this.audit(tenantId, "", "endpoint.archive.policy", "audit", actor.label, `Archive rules revoked=${policy.autoArchiveRevoked} staleDays=${policy.autoArchiveStaleDays}`, {}, deviceBlank());
    return policy;
  }

  archiveEndpoint(tenantId: string, endpointId: string, actor: Actor) {
    this.assertFleetAdmin(actor);
    const endpoint = this.ownedEndpoint(tenantId, endpointId);
    endpoint.archivedAt = nowIso();
    endpoint.restoredAt = "";
    this.store.updateEndpoint(endpoint);
    this.audit(tenantId, endpointId, "endpoint.archived", "audit", actor.label, `${endpoint.hostname} was archived`, {}, deviceBlank());
    return { id: endpoint.id, archivedAt: endpoint.archivedAt };
  }

  restoreEndpoint(tenantId: string, endpointId: string, actor: Actor) {
    this.assertFleetAdmin(actor);
    const endpoint = this.ownedEndpoint(tenantId, endpointId);
    endpoint.archivedAt = "";
    endpoint.restoredAt = nowIso();
    this.store.updateEndpoint(endpoint);
    this.audit(tenantId, endpointId, "endpoint.restored", "allow", actor.label, `${endpoint.hostname} was restored from archive`, {}, deviceBlank());
    return { id: endpoint.id, archivedAt: "", restoredAt: endpoint.restoredAt };
  }

  private maintainFleet(tenantId: string) {
    const tenant = this.store.getTenant(tenantId);
    if (!tenant) return;
    this.maybePrune(tenantId);
    const policy = archivePolicyOf(tenant);
    const now = Date.now();
    const rows = this.store.listEndpoints(tenantId);
    const seen = new Set<string>();
    for (const row of rows) {
      const machineId = (row.machineId || "").trim();
      if (!machineId || row.sample || seen.has(machineId)) continue;
      seen.add(machineId);
      const keeper = canonicalMachineEndpoint(rows, machineId);
      if (!keeper) continue;
      for (const extra of duplicateMachineEndpoints(rows, machineId, keeper.id)) {
        if (extra.archivedAt) continue;
        extra.archivedAt = nowIso();
        this.store.updateEndpoint(extra);
        this.audit(tenantId, extra.id, "endpoint.deduped", "audit", "system", `${extra.hostname} was archived as a duplicate of ${keeper.hostname} (${machineId})`, {}, deviceBlank());
      }
    }
    for (const row of this.store.listEndpoints(tenantId)) {
      if (!shouldAutoArchive(row, policy, now)) continue;
      row.archivedAt = nowIso();
      this.store.updateEndpoint(row);
      this.audit(tenantId, row.id, "endpoint.archived", "audit", "system", `${row.hostname} was auto-archived`, {}, deviceBlank());
    }
  }

  private assertFleetAdmin(actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role && actor.role !== "admin") throw new ServiceError(403, "Only an administrator can archive or restore endpoints.");
  }

  noteUnconfiguredSyncCorrection(tenantId: string) {
    this.requireTenant(tenantId);
    if (this.store.hasEventType(tenantId, "directory.sync_corrected")) return;
    const prior = this.store.queryEvents(tenantId, { types: ["directory.synced"] }).filter((event) => !/connector=/.test(event.detail));
    this.audit(tenantId, "", "directory.sync_corrected", "audit", "system", `Noted ${prior.length} earlier directory.synced rows written without a configured connector. Original rows were left in place so the hash chain still verifies.`, {}, deviceBlank());
  }

  async sync(tenantId: string, stage: "preview" | "production", actor: Actor) {
    const tenant = this.requireTenant(tenantId);
    if (!directoryConfigured(tenant) && directoryMode(stage, tenant.entraTenantId, tenant.adBaseDn || "") !== "sample") {
      throw new ServiceError(400, "No directory connector is configured.");
    }
    const bind = this.adBind(tenantId);
    const mode: GraphMode = directoryMode(stage, tenant.entraTenantId, tenant.adBaseDn || "", bind);
    if (!directoryConfigured(tenant) && mode !== "sample") {
      throw new ServiceError(400, "No directory connector is configured.");
    }
    if (!directoryConfigured(tenant)) {
      throw new ServiceError(400, "No directory connector is configured.");
    }
    const started = Date.now();
    let snapshot: DirectorySnapshot;
    try {
      snapshot = await syncDirectory(tenant.entraTenantId, mode, tenant.adBaseDn || "", bind);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Microsoft Graph could not be reached.";
      this.store.putRecord({ id: `dirsync_${tenantId}`, tenantId, kind: "directory-sync", json: { error: message, at: nowIso() } });
      this.audit(tenantId, "", "directory.sync_failed", "block", actor.label, `connector=${mode} result=failed durationMs=${Date.now() - started} error=${message}`, {}, deviceBlank());
      throw new ServiceError(502, message);
    }
    const previous = this.store.getDirectory(tenantId);
    this.store.setDirectory(tenantId, snapshot);
    this.applyDirectory(tenantId, snapshot);
    this.store.putRecord({ id: `dirsync_${tenantId}`, tenantId, kind: "directory-sync", json: { error: "", at: nowIso(), counts: countsOf(snapshot) } });
    const durationMs = Date.now() - started;
    const counts = countsOf(snapshot);
    const changed = !previous || previous.syncedAt !== snapshot.syncedAt && countsOf(previous).groups !== counts.groups;
    const connector = mode === "sample" ? "sample" : (tenant.entraTenantId && tenant.adBaseDn ? "entra+ad" : tenant.adBaseDn ? "ad" : "entra");
    const detail = `connector=${connector} result=ok groups=${counts.groups} users=${counts.users} devices=${counts.devices} durationMs=${durationMs}`;
    if (actor.label !== "system" || changed) {
      this.audit(tenantId, "", "directory.synced", "allow", actor.label, mode === "sample" ? `Refreshed the sample directory ${detail}` : `Synced directory ${detail}`, {}, deviceBlank());
    } else {
      this.maybeDailySyncSummary(tenantId, detail);
    }
    return { ...snapshot, mode, connector, durationMs, counts };
  }

  directory(tenantId: string, stage: "preview" | "production") {
    const tenant = this.requireTenant(tenantId);
    const snapshot = this.store.getDirectory(tenantId);
    const mode = directoryMode(stage, tenant.entraTenantId, tenant.adBaseDn || "", this.adBind(tenantId));
    return { tenant: publicTenant(tenant), snapshot: snapshot || null, mode, status: this.directoryStatus(tenantId, stage) };
  }

  adConnectorRecord(tenantId: string): AdConnectorRecord | undefined {
    const row = this.store.listRecords(tenantId, "ad-connector")[0]?.json as AdConnectorRecord | undefined;
    if (!row) return undefined;
    return { url: row.url || "", bindDn: row.bindDn || "", password: row.password || "", updatedAt: row.updatedAt || "" };
  }

  adBind(tenantId: string): AdBind {
    return bindFromStored(this.adConnectorRecord(tenantId));
  }

  publicAdConnector(tenantId: string) {
    return publicAdConnector(this.adConnectorRecord(tenantId), this.requireTenant(tenantId));
  }

  saveAdConnector(tenantId: string, input: Record<string, unknown>, actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role && actor.role !== "admin") throw new ServiceError(403, "Only an administrator can change connector settings.");
    const tenant = this.requireTenant(tenantId);
    const existing = this.adConnectorRecord(tenantId);
    const url = String(input.url || existing?.url || "").trim();
    const bindDn = String(input.bindDn || existing?.bindDn || "").trim();
    const incoming = String(input.password || "");
    const password = !incoming || incoming === "••••••••" ? (existing?.password || "") : incoming;
    if (url) {
      let parsed: URL;
      try { parsed = new URL(url); } catch { throw new ServiceError(400, "The Active Directory URL must be ldaps://dc.example:636."); }
      if (parsed.protocol !== "ldaps:") throw new ServiceError(400, "Active Directory sync uses LDAPS only. Plain LDAP is refused.");
      if (parsed.username || parsed.password) throw new ServiceError(400, "Put the bind account in the bind DN field, not in the URL.");
    }
    if (bindDn && bindDn.length > 200) throw new ServiceError(400, "The bind DN is too long.");
    if (input.baseDn !== undefined) this.updateTenant(tenantId, { adBaseDn: String(input.baseDn || "") });
    const row: AdConnectorRecord = { url, bindDn, password, updatedAt: nowIso() };
    this.store.putRecord({ id: `adconn_${tenantId}`, tenantId, kind: "ad-connector", json: row });
    this.audit(tenantId, "", "directory.ad_connector_saved", "allow", actor.label, "Saved the on-prem Active Directory connector", {}, deviceBlank());
    return this.publicAdConnector(tenant.id);
  }

  connectorsView(tenantId: string, stage: "preview" | "production") {
    const tenant = this.requireTenant(tenantId);
    const directory = this.directory(tenantId, stage);
    const purview = this.purviewLabels(tenantId);
    const siem = this.siemStatus(tenantId);
    const signatures = this.signatureView(tenantId);
    const endpoints = this.store.listEndpoints(tenantId);
    const ad = this.publicAdConnector(tenantId);
    const consented = this.store.hasEventType(tenantId, "directory.entra_consented");
    const microsoft = microsoftBadge({ tenant, directory: directory.status, consented });
    const identity = windowsIdentitySummary(endpoints);
    const lastDirectorySync = directory.status.syncedAt || directory.snapshot?.syncedAt || "";
    return {
      microsoft: {
        badge: microsoft,
        configured: Boolean(tenant.entraTenantId) || consented,
        tenantId: tenant.entraTenantId || "",
        consented,
        lastSyncAt: lastDirectorySync,
        capabilities: [
          { id: "entra", label: "Azure / Entra ID devices and users", ready: microsoft !== "Not configured" },
          { id: "purview", label: "Microsoft Purview sensitivity labels", ready: microsoft !== "Not configured" },
          { id: "intune", label: "Intune managed devices", ready: microsoft !== "Not configured" },
        ],
      },
      purview: {
        badge: purviewBadge({ source: purview.source, warning: purview.warning, syncedAt: purview.syncedAt, microsoft, labelCount: purview.labels.length }),
        source: purview.source,
        syncedAt: purview.syncedAt,
        warning: purview.warning,
        labelCount: purview.labels.length,
        permission: purview.permission,
      },
      siem: {
        badge: siemBadge(siem.destinations),
        destinations: siem.destinations,
        pending: siem.pending,
        retrying: siem.retrying,
        dead: siem.dead,
        sent: siem.sent,
        lastSuccess: siem.lastSuccess,
        deadLetters: siem.deadLetters,
      },
      ad: {
        badge: adBadge({ tenant, stored: this.adConnectorRecord(tenantId), directory: directory.status, stage }),
        ...ad,
        lastSyncAt: lastDirectorySync,
        windowsIdentity: identity,
      },
      clamav: {
        badge: clamavBadge({ activeVersion: signatures.active?.version || "", lastSyncAt: signatures.settings?.lastSyncAt || "" }),
        activeVersion: signatures.active?.version || "",
        lastSyncAt: signatures.settings?.lastSyncAt || signatures.active?.importedAt || "",
        autoSync: signatures.settings?.autoSync === true,
        synced: signatures.synced,
        stale: signatures.stale,
        enrolled: signatures.enrolled,
      },
      intune: {
        badge: intuneBadge({ microsoft, devices: (directory.snapshot?.intuneDevices || []).length, snapshot: directory.snapshot }),
        devices: (directory.snapshot?.intuneDevices || []).length,
        lastSyncAt: lastDirectorySync,
      },
      defender: {
        badge: defenderBadge(endpoints),
        reporting: endpoints.filter((row) => !row.sample && !row.revokedAt && !row.archivedAt && /defender/i.test(row.scanner || "")).length,
        windows: endpoints.filter((row) => !row.sample && !row.revokedAt && !row.archivedAt && row.os.toLowerCase().includes("windows")).length,
      },
      approvalWebhook: {
        badge: (process.env.USBC_APPROVAL_WEBHOOK_URL || "").trim() ? "Ready" as const : "Not configured" as const,
        configured: Boolean((process.env.USBC_APPROVAL_WEBHOOK_URL || "").trim()),
      },
    };
  }

  async approve(tenantId: string, grantId: string, minutes: number | undefined, actor: Actor, stage: "preview" | "production", comment = "") {
    const grant = this.ownedGrant(tenantId, grantId);
    if (grant.status !== "pending") throw new ServiceError(400, "That request is no longer waiting.");
    this.requirePermission(tenantId, actor, "approvals:decide", this.scopeTargetForEndpoint(tenantId, grant.endpointId));
    this.assertNotAuditor(actor);
    const route = grant.approvalRoute || "security";
    const admin = this.actorIsAdmin(tenantId, actor);
    if (route === "manager" && !admin) {
      this.rejectSelfApproval(tenantId, grant, actor);
      if (!this.isManager(actor, grant)) throw new ServiceError(403, "Only this person's manager can approve this request.");
      if (grant.approvalPolicy === "manager-then-security") {
        grant.approvalRoute = "security";
        grant.decisionComment = clip(comment, 300);
        grant.approvalTokenHash = "";
        this.store.updateGrant(grant);
        this.audit(tenantId, grant.endpointId, "jit.approved", "allow", actor.label, "Manager approved. Waiting for a security approver.", { grantId: grant.id }, grantDevice(grant));
        return publicGrant(grant);
      }
    } else {
      if (route !== "manager") this.assertNotSelf(actor, grant.subjectUpn || "", grant.subjectSid || "");
      this.rejectSelfApproval(tenantId, grant, actor);
      await this.assertApprover(tenantId, grant.endpointId, actor, stage);
    }
    grant.decisionComment = clip(comment, 300);
    const policy = this.policyForEndpoint(grant.endpointId);
    if (policy && policy.document.jit.enabled === false) throw new ServiceError(400, "Temporary access is turned off for this computer.");
    const max = policy?.document.jit.maxMinutes || 240;
    const chosen = Math.min(Math.max(minutes || grant.minutes || 120, 15), max);
    this.assertStorageGrant(grant);
    return this.activate(grant, chosen, actor.label);
  }

  async deny(tenantId: string, grantId: string, actor: Actor, stage: "preview" | "production", comment = "") {
    const grant = this.ownedGrant(tenantId, grantId);
    if (grant.status !== "pending") throw new ServiceError(400, "That request is no longer waiting.");
    this.requirePermission(tenantId, actor, "approvals:decide", this.scopeTargetForEndpoint(tenantId, grant.endpointId));
    this.assertNotAuditor(actor);
    this.rejectSelfApproval(tenantId, grant, actor);
    if ((grant.approvalRoute || "security") === "manager" && !this.actorIsAdmin(tenantId, actor)) {
      if (!this.isManager(actor, grant)) throw new ServiceError(403, "Only this person's manager can deny this request.");
    } else {
      await this.assertApprover(tenantId, grant.endpointId, actor, stage);
    }
    grant.decisionComment = clip(comment, 300);
    grant.status = "denied";
    grant.decidedAt = nowIso();
    grant.approver = actor.label;
    this.store.updateGrant(grant);
    this.audit(tenantId, grant.endpointId, "jit.denied", "block", actor.label, grant.reason, { grantId: grant.id }, grantDevice(grant));
    this.emitNotify(tenantId, "exception.denied", "USB access request denied", { grantId: grant.id });
    return publicGrant(grant);
  }

  async issueGrant(tenantId: string, input: { endpointId: string; vendorId: string; productId: string; serial?: string; className?: string; name?: string; reason?: string; minutes?: number; subjectUpn?: string; subjectSid?: string; access?: "read" | "write" }, actor: Actor, stage: "preview" | "production") {
    const endpoint = this.ownedEndpoint(tenantId, input.endpointId);
    this.assertNotAuditor(actor);
    this.assertNotSelf(actor, input.subjectUpn || "", input.subjectSid || "");
    this.rejectStarSubject(clip(input.subjectUpn || "", 180), clip(input.subjectSid || "", 180));
    await this.assertApprover(tenantId, endpoint.id, actor, stage);
    const policy = this.policyForEndpoint(endpoint.id);
    if (policy && policy.document.jit.enabled === false) throw new ServiceError(400, "Temporary access is turned off for this computer.");
    const max = policy?.document.jit.maxMinutes || 240;
    const minutes = Math.min(Math.max(input.minutes || 30, 15), max);
    const className = clip(input.className || "storage", 32).toLowerCase();
    const subjectUpn = clip(input.subjectUpn || "", 180);
    const subjectSid = clip(input.subjectSid || "", 180);
    this.rejectStarSubject(subjectUpn, subjectSid);
    const reason = clip(input.reason || "", 300);
    if (reason.length < 3) throw new ServiceError(400, "Add a short reason so an admin knows why this is needed.");
    if (className !== "storage" && className !== "volume") throw new ServiceError(400, "Timed access is only for removable storage. Use Allow or Block for peripherals.");
    if (!clip(input.serial || "", 128)) throw new ServiceError(400, "Temporary storage access needs a stable device serial. Vendor and product IDs alone are not enough.");
    if ((className === "storage" || className === "volume") && !subjectUpn && !subjectSid) throw new ServiceError(400, "Temporary USB storage access needs the person it is for.");
    this.rejectSelfApproval(tenantId, { subjectUpn, subjectSid, requestedBy: subjectUpn } as Grant, actor);
    const grant: Grant = {
      id: newId("gr"), tenantId, endpointId: endpoint.id,
      vendorId: norm(input.vendorId), productId: norm(input.productId), serial: clip(input.serial || "", 128),
      className, deviceName: clip(input.name || "USB device", 120),
      reason, minutes, status: "pending",
      requestedAt: nowIso(), decidedAt: "", expiresAt: "", approver: "", code: "", clientRequestId: "", expiryAudited: false,
      subjectUpn, subjectSid, access: input.access === "write" ? "write" : "read",
    };
    this.assertStorageGrant(grant);
    this.store.insertGrant(grant);
    return this.activate(grant, minutes, actor.label);
  }

  async revokeGrant(tenantId: string, grantId: string, actor: Actor, reason = "") {
    const grant = this.ownedGrant(tenantId, grantId);
    this.expireGrants(tenantId);
    const current = this.store.getGrant(grant.id) || grant;
    if (current.status !== "approved" || !current.expiresAt || Date.parse(current.expiresAt) <= Date.now()) {
      throw new ServiceError(400, "That temporary access is not active.");
    }
    this.requirePermission(tenantId, actor, "approvals:decide", this.scopeTargetForEndpoint(tenantId, current.endpointId));
    this.assertNotAuditor(actor);
    await this.assertApprover(tenantId, current.endpointId, actor, actor.stage);
    current.status = "expired";
    current.expiryAudited = true;
    current.code = "";
    current.expiresAt = nowIso();
    current.decisionComment = clip(reason, 300);
    this.store.updateGrant(current);
    const endpoint = this.store.getEndpoint(current.endpointId);
    if (endpoint) {
      endpoint.syncGeneration = (endpoint.syncGeneration || 0) + 1;
      endpoint.syncRequestedAt = nowIso();
      this.store.updateEndpoint(endpoint);
    }
    this.audit(tenantId, current.endpointId, "jit.ended", "block", actor.label, clip(reason, 300) || "Temporary access revoked", { grantId: current.id }, grantDevice(current));
    this.emitNotify(tenantId, "exception.ended", "Temporary access ended early", { grantId: current.id });
    return publicGrant(current);
  }

  events(tenantId: string) {
    this.requireTenant(tenantId);
    const events = this.store.listEvents(tenantId);
    return { events: events.map(publicEvent), chain: this.chainStatus(tenantId, true) };
  }

  eventCount(tenantId: string) {
    this.requireTenant(tenantId);
    return this.store.countEvents(tenantId);
  }

  verify(tenantId: string): VerifyResult {
    this.requireTenant(tenantId);
    const result = verifyTenantChain(this.store, tenantId);
    resetChainCache(this.store);
    cachedChainStatus(this.store, tenantId, { full: true });
    return result;
  }

  evidence(tenantId: string) {
    const tenant = this.requireTenant(tenantId);
    const events = this.store.listEvents(tenantId);
    return { tenant: tenant.name, generatedAt: nowIso(), chain: verifyTenantChain(this.store, tenantId), events };
  }

  enroll(rawToken: string, meta: { hostname: string; os: string; osVersion: string; agentVersion: string; csrPem: string; machineId?: string; agentToken?: string; certFingerprint?: string }) {
    const hash = sha256(rawToken);
    const existing = this.store.tokenByHash(hash);
    if (!existing || existing.usedAt || existing.revokedAt || Date.parse(existing.expiresAt) < Date.now()) throw new ServiceError(401, "That enrollment token is not valid.");
    const machineId = clip(meta.machineId || "", 120);
    this.maintainFleet(existing.tenantId);
    const rebound = machineId ? canonicalMachineEndpoint(this.store.listEndpoints(existing.tenantId), machineId) : undefined;
    if (rebound?.revokedAt) {
      this.audit(existing.tenantId, rebound.id, "endpoint.enroll.revoked_rejected", "block", rebound.hostname, `${rebound.hostname} enrollment was refused because the endpoint is revoked (${machineId})`, {}, deviceBlank());
      throw new ServiceError(409, "This computer is revoked. An administrator must un-revoke or delete the stale endpoint before it can enroll again.");
    }
    if (rebound && !this.provesEndpoint(rebound, meta.agentToken || "", meta.certFingerprint || "")) {
      this.audit(existing.tenantId, rebound.id, "endpoint.enroll.conflict", "block", rebound.hostname, `${rebound.hostname} enrollment was refused because the hardware identity is already enrolled (${machineId})`, {}, deviceBlank());
      throw new ServiceError(409, "This hardware identity is already enrolled. An administrator must re-enroll or revoke and delete the stale endpoint, or this computer must prove its current agent credential.");
    }
    const token = this.store.claimToken(hash, nowIso());
    if (!token) throw new ServiceError(401, "That enrollment token is not valid.");
    const plainToken = newToken("usbc_ep");
    if (rebound) {
      rebound.hostname = clip(meta.hostname, 120) || rebound.hostname;
      rebound.os = clip(meta.os, 40) || rebound.os;
      rebound.osVersion = clip(meta.osVersion, 80) || rebound.osVersion;
      rebound.agentVersion = clip(meta.agentVersion, 40) || rebound.agentVersion;
      rebound.tokenHash = sha256(plainToken);
      rebound.tokenExpiresAt = new Date(Date.now() + AGENT_TOKEN_MS).toISOString();
      rebound.lastSeenAt = nowIso();
      rebound.machineId = machineId;
      rebound.archivedAt = "";
      rebound.restoredAt = "";
      this.store.updateEndpoint(rebound);
      this.audit(token.tenantId, rebound.id, "endpoint.reenrolled", "allow", rebound.hostname, `${rebound.hostname} re-enrolled after proving its agent credential`, {}, deviceBlank());
      return { endpoint: rebound, plainToken, csrPem: meta.csrPem };
    }
    const endpoint: Endpoint = {
      id: newId("ep"), tenantId: token.tenantId, hostname: clip(meta.hostname, 120) || "computer",
      os: clip(meta.os, 40), osVersion: clip(meta.osVersion, 80), agentVersion: clip(meta.agentVersion, 40),
      tokenHash: sha256(plainToken), certFingerprint: "", unlockKey: "",
      lastSeenAt: nowIso(), createdAt: nowIso(), entraDeviceId: "", groupIds: [], reportedAdGroups: [], intune: "not_enrolled", sample: false,
      tokenExpiresAt: new Date(Date.now() + AGENT_TOKEN_MS).toISOString(), revokedAt: "", machineId,
    };
    this.store.insertEndpoint(endpoint);
    this.audit(token.tenantId, endpoint.id, "endpoint.enrolled", "allow", endpoint.hostname, `${endpoint.hostname} enrolled`, {}, deviceBlank());
    return { endpoint, plainToken, csrPem: meta.csrPem };
  }

  finishEnroll(endpointId: string, fingerprint: string, devicePublicKey = "") {
    const endpoint = this.store.getEndpoint(endpointId);
    if (!endpoint) throw new ServiceError(404, "That computer was not found.");
    endpoint.certFingerprint = fingerprint;
    if (devicePublicKey.trim()) endpoint.devicePublicKey = devicePublicKey.trim().slice(0, 120);
    this.store.updateEndpoint(endpoint);
  }

  private provesEndpoint(endpoint: Endpoint, agentToken: string, certFingerprint: string): boolean {
    if (certFingerprint && endpoint.certFingerprint && endpoint.certFingerprint === certFingerprint) return true;
    if (!agentToken || !endpoint.tokenHash || endpoint.revokedAt) return false;
    if (!endpoint.tokenExpiresAt || Date.parse(endpoint.tokenExpiresAt) <= Date.now()) return false;
    return sameHash(endpoint.tokenHash, sha256(agentToken));
  }

  private bindMachineId(endpoint: Endpoint, raw: string) {
    const machineId = clip(raw, 120);
    if (!machineId) return;
    if (endpoint.machineId && endpoint.machineId !== machineId) {
      throw new ServiceError(409, "This computer's hardware identity does not match the enrolled record.");
    }
    const owner = this.store.listEndpoints(endpoint.tenantId).find((row) => row.machineId === machineId && row.id !== endpoint.id && !row.sample && !row.archivedAt);
    if (owner) throw new ServiceError(409, "That hardware identity already belongs to another enrolled computer.");
    if (!endpoint.machineId) endpoint.machineId = machineId;
  }

  agentFromToken(raw: string): Endpoint {
    const endpoint = this.store.endpointByToken(sha256(raw || ""));
    this.assertAgentCredential(endpoint, raw);
    return endpoint;
  }

  assertAgentCredential(endpoint: Endpoint | undefined, raw: string): asserts endpoint is Endpoint {
    if (!endpoint || endpoint.revokedAt || !raw || endpoint.tokenHash !== sha256(raw)) throw new ServiceError(401, "Unauthorized");
    if (!endpoint.tokenExpiresAt || Date.parse(endpoint.tokenExpiresAt) <= Date.now()) throw new ServiceError(401, "Unauthorized");
  }

  refreshToken(endpoint: Endpoint): { token: string; expiresAt: string } {
    if (endpoint.revokedAt) throw new ServiceError(401, "Unauthorized");
    const plain = newToken("usbc_ep");
    endpoint.tokenHash = sha256(plain);
    endpoint.tokenExpiresAt = new Date(Date.now() + AGENT_TOKEN_MS).toISOString();
    this.store.updateEndpoint(endpoint);
    this.audit(endpoint.tenantId, endpoint.id, "endpoint.token", "allow", endpoint.hostname, "Agent token rotated", {}, deviceBlank());
    return { token: plain, expiresAt: endpoint.tokenExpiresAt };
  }

  requestSync(tenantId: string, endpointId: string, actor: Actor) {
    this.assertSyncRole(actor);
    this.requireTenant(tenantId);
    const targets = endpointId
      ? [this.ownedEndpoint(tenantId, endpointId)]
      : liveEndpoints(this.store.listEndpoints(tenantId));
    if (endpointId && targets[0]?.revokedAt) throw new ServiceError(409, "That computer was revoked.");
    const now = nowIso();
    for (const endpoint of targets) {
      endpoint.syncRequestedAt = now;
      endpoint.syncGeneration = (endpoint.syncGeneration || 0) + 1;
      this.store.updateEndpoint(endpoint);
      this.audit(tenantId, endpoint.id, "endpoint.sync_requested", "audit", actor.label, `Policy sync requested for ${endpoint.hostname}`, {}, deviceBlank());
    }
    return { requested: targets.length, syncRequestedAt: now, endpointIds: targets.map((row) => row.id) };
  }

  revokeEndpoint(tenantId: string, endpointId: string, actor: Actor) {
    const endpoint = this.ownedEndpoint(tenantId, endpointId);
    endpoint.revokedAt = nowIso();
    endpoint.tokenHash = "";
    endpoint.tokenExpiresAt = "";
    this.store.updateEndpoint(endpoint);
    this.audit(tenantId, endpointId, "endpoint.revoked", "block", actor.label, `${endpoint.hostname} was revoked`, {}, deviceBlank());
    return { id: endpoint.id, revokedAt: endpoint.revokedAt };
  }

  agentFromCert(fingerprint: string): Endpoint {
    const endpoint = this.store.endpointByCert(fingerprint);
    if (!endpoint) throw new ServiceError(401, "Unauthorized");
    return endpoint;
  }

  agentPolicy(endpoint: Endpoint, sessions: { upn?: string; sid?: string; name?: string; objectId?: string; locked?: boolean; active?: boolean; groupIds?: string[] }[] = []) {
    this.touch(endpoint);
    this.expireGrants(endpoint.tenantId);
    this.expireExceptions(endpoint.tenantId);
    const directory = this.store.getDirectory(endpoint.tenantId);
    const subjects = (sessions || []).slice(0, 16).map((session) => {
      const locked = Boolean(session.locked) || session.active === false;
      const logon = clip(session.upn || session.name || "", 180);
      if (locked) {
        return { upn: clip(session.upn || "", 180), sid: clip(session.sid || "", 180), name: clip(session.name || "", 120), objectId: "", groupIds: [] as string[], locked: true, unresolved: false, logon };
      }
      const identity = resolveIdentity(directory, { upn: session.upn, sid: session.sid, name: session.name, objectId: session.objectId });
      if (!identity) {
        return { upn: logon, sid: clip(session.sid || "", 180), name: clip(session.name || session.upn || "", 120), objectId: "", groupIds: [] as string[], locked: false, unresolved: true, logon };
      }
      return {
        upn: identity.upn, sid: identity.sid, name: clip(identity.name, 120), objectId: identity.objectId,
        groupIds: identity.groupIds, locked: false, unresolved: false, logon,
        riskLevel: identity.riskLevel || "",
      };
    });
    endpoint.consoleUser = subjects.filter((session) => !session.locked && (session.upn || session.sid)).map((session) => session.upn || session.sid).join(", ");
    this.store.updateEndpoint(endpoint);
    const grants = this.store.listGrants(endpoint.tenantId).filter((grant) => grant.endpointId === endpoint.id && grant.status === "approved" && Date.parse(grant.expiresAt) > Date.now()).map((grant) => ({
      id: grant.id, vendorId: grant.vendorId, productId: grant.productId, serial: grant.serial, class: grant.className, expiresAt: grant.expiresAt,
      subjectUpn: grant.subjectUpn || "", subjectSid: grant.subjectSid || "", access: grant.access || "write",
      breakGlass: false,
    }));
    const accessRequests = this.endpointAccessRequests(endpoint);
    const expected = this.expectedPolicy(endpoint);
    const notice = agentNotices(listSignatureRecords(this.store, endpoint.tenantId));
    const snapshot = {
      version: expected.version, policyId: expected.policyId, policyName: expected.policyName, policyHash: expected.hash, syncGeneration: endpoint.syncGeneration || 0,
      policy: expected.document, grants, accessRequests, subjects, compliance: endpoint.intune || "",
      signatures: notice.signatures, yaraSignatures: notice.yaraSignatures,
      update: this.agentUpdateManifest(endpoint),
      uninstallPinHash: endpoint.uninstallPinHash || this.store.getTenant(endpoint.tenantId)?.uninstallPinHash || "",
      endpointGroupIds: endpoint.groupIds || [],
      endpointContext: {
        hostname: endpoint.hostname,
        ipAddresses: this.endpointFacts(endpoint).ipAddresses,
        tags: endpoint.tags || [],
        domain: this.endpointFacts(endpoint).domain,
        os: endpoint.os,
      },
    };
    return { ...snapshot, ...signCanonical(snapshot) };
  }

  ingest(endpoint: Endpoint, events: IncomingEvent[]) {
    this.touch(endpoint);
    this.ensureRollups(endpoint.tenantId);
    const accepted = [];
    const throttled: string[] = [];
    const windowSec = coalesceWindowSec();
    const maxPerMin = endpointMaxPerMin();
    const expected = this.expectedPolicy(endpoint);
    for (const event of events.slice(0, 100)) {
      const clientEventId = clip(event.clientEventId || "", 80);
      const existing = this.store.eventByClient(endpoint.id, clientEventId);
      if (existing) {
        accepted.push({ clientEventId, seq: existing.seq, hash: existing.hash });
        continue;
      }
      const eventType = clip(event.type || "device.blocked", 60);
      if (!criticalSecurityEvent(eventType) && this.endpointBurstExceeded(endpoint, maxPerMin)) {
        this.noteThrottle(endpoint);
        throttled.push(clientEventId);
        continue;
      }
      const device: Device = event.device || { vendorId: "", productId: "", serial: "", class: "" };
      const detail = clip(sanitizeSensitiveDetail(eventType, event.detail || ""), 4000);
      const decision = clip(event.decision || "", 20);
      const observedAt = clip(event.observedAt || nowIso(), 40);
      const ruleId = clip(event.ruleId || "", 80);
      const names = resolveNames({
        policyId: clip(event.policyId || expected.policyId, 80),
        policyName: clip(event.policyName || expected.policyName, 80),
        ruleId,
        ruleName: clip(event.ruleName || "", 80),
      }, this.store.listPolicies(endpoint.tenantId));
      const candidate = {
        tenantId: endpoint.tenantId,
        endpointId: endpoint.id,
        type: eventType,
        decision,
        vendorId: norm(device.vendorId || ""),
        productId: norm(device.productId || ""),
        serial: clip(device.serial || "", 128),
        deviceName: clip(device.name || "", 120),
        ruleId,
        detail,
      };
      const coalesced = canCoalesce(eventType) ? this.findCoalesce(endpoint, candidate, windowSec) : undefined;
      if (coalesced) {
        const updated = bumpCoalesce(coalesced, observedAt);
        this.store.updateEvent(updated);
        this.bumpRollup(updated, 1);
        accepted.push({ clientEventId, seq: updated.seq, hash: updated.hash, coalesced: true });
        continue;
      }
      const stored = this.audit(endpoint.tenantId, endpoint.id, eventType, decision, endpoint.hostname, detail, { ruleId }, {
        vendorId: candidate.vendorId, productId: candidate.productId, serial: candidate.serial,
        class: clip(device.class || "", 32).toLowerCase(), name: candidate.deviceName,
      }, observedAt, clientEventId, "agent", names);
      this.bumpRollup(stored, 1);
      if (device.vendorId || device.productId) {
        this.store.upsertDevice({
          id: newId("dev"), tenantId: endpoint.tenantId, endpointId: endpoint.id,
          vendorId: candidate.vendorId, productId: candidate.productId, serial: candidate.serial,
          className: clip(device.class || "", 32).toLowerCase(), name: candidate.deviceName,
          lastDecision: decision, lastSeenAt: nowIso(),
        });
      }
      accepted.push({ clientEventId, seq: stored.seq, hash: stored.hash });
    }
    return { accepted, throttled, retryAfter: throttled.length ? 60 : 0 };
  }

  inventory(endpoint: Endpoint, devices: Device[]) {
    this.touch(endpoint);
    for (const device of devices.slice(0, 200)) {
      this.store.upsertDevice({
        id: newId("dev"), tenantId: endpoint.tenantId, endpointId: endpoint.id,
        vendorId: norm(device.vendorId || ""), productId: norm(device.productId || ""), serial: clip(device.serial || "", 128),
        className: clip(device.class || "", 32).toLowerCase(), name: clip(device.name || "", 120),
        lastDecision: "", lastSeenAt: nowIso(),
        encrypted: Object.prototype.hasOwnProperty.call(device, "encrypted") ? device.encrypted : undefined,
      });
    }
    return { stored: Math.min(devices.length, 200) };
  }

  heartbeat(endpoint: Endpoint, info: { agentVersion?: string; trayVersion?: string; updateStatus?: string; updateError?: string; entraDeviceId?: string; machineId?: string; adGroups?: string[]; appliedPolicyVersion?: number; appliedPolicyHash?: string; syncGeneration?: number; signatureSha256?: string; signatureVersion?: string; yaraSignatureSha256?: string; yaraSignatureVersion?: string; applyError?: string; consoleUser?: string; userSid?: string; userUpn?: string; groupIds?: string[]; ipAddresses?: string[]; clientIp?: string; domain?: string; tags?: string[] }) {
    if (info.consoleUser) endpoint.consoleUser = clip(info.consoleUser, 180);
    if (info.userSid) endpoint.consoleUserSid = clip(info.userSid, 180);
    if (info.userUpn) endpoint.consoleUserUpn = clip(info.userUpn, 180);
    if (Array.isArray(info.groupIds)) endpoint.consoleGroups = info.groupIds.map((item) => clip(String(item), 180)).filter(Boolean).slice(0, 64);
    if (Array.isArray(info.ipAddresses)) {
      endpoint.ipAddresses = info.ipAddresses.map((item) => clip(String(item), 64)).filter((item) => Boolean(parseIp(item))).slice(0, 16);
    }
    const observed = observedClientIp(info.clientIp || "");
    if (observed) endpoint.clientIp = clip(observed, 64);
    if (info.domain) endpoint.reportedDomain = clip(info.domain, 180);
    endpoint.lastSeenAt = nowIso();
    if (endpoint.restoredAt) endpoint.restoredAt = "";
    if (info.machineId) this.bindMachineId(endpoint, info.machineId);
    if (info.agentVersion) endpoint.agentVersion = clip(info.agentVersion, 40);
    if (info.trayVersion) endpoint.trayVersion = clip(info.trayVersion, 40);
    const reported = normalizeUpdateStatus(info.updateStatus || "");
    if (reported) {
      const previous = endpoint.updateStatus || "";
      endpoint.updateStatus = reported;
      endpoint.updateError = reported === "failed" || reported === "rolled_back" ? clip(info.updateError || "", 300) : "";
      if (reported === "succeeded" || reported === "up_to_date") {
        endpoint.lastUpdatedAt = nowIso();
        endpoint.updateRequestedAt = "";
        endpoint.desiredVersion = "";
        endpoint.updateError = "";
      }
      if (reported !== previous) {
        if (reported === "succeeded") this.audit(endpoint.tenantId, endpoint.id, "agent.update.succeeded", "allow", endpoint.hostname, `${endpoint.hostname} updated to ${endpoint.agentVersion}`, {}, deviceBlank());
        if (reported === "failed") this.audit(endpoint.tenantId, endpoint.id, "agent.update.failed", "block", endpoint.hostname, clip(info.updateError || "Client update failed", 300), {}, deviceBlank());
        if (reported === "rolled_back") this.audit(endpoint.tenantId, endpoint.id, "agent.update.rolled_back", "block", endpoint.hostname, clip(info.updateError || "Client update rolled back", 300), {}, deviceBlank());
      }
    } else if (info.agentVersion && info.agentVersion === this.updatePolicy(endpoint.tenantId).targetVersion && (!info.trayVersion || info.trayVersion === this.updatePolicy(endpoint.tenantId).targetVersion)) {
      endpoint.updateStatus = "up_to_date";
    }
    if (Array.isArray(info.adGroups)) {
      endpoint.reportedAdGroups = info.adGroups.map((item) => clip(String(item), 180)).filter(Boolean).slice(0, 64);
    }
    if (info.applyError) endpoint.applyError = clip(info.applyError, 300);
    else if (info.appliedPolicyHash) endpoint.applyError = "";
    const hash = clip(info.appliedPolicyHash || "", 64);
    if (hash) {
      const expected = this.expectedPolicy(endpoint).hash;
      if (!/^[a-f0-9]{64}$/.test(hash) || hash !== expected) {
        this.store.updateEndpoint(endpoint);
        throw new ServiceError(400, "The agent policy acknowledgement hash does not match the signed policy.");
      }
      endpoint.appliedPolicyHash = hash;
      if (Number.isFinite(info.appliedPolicyVersion)) endpoint.appliedPolicyVersion = Math.max(0, Math.round(Number(info.appliedPolicyVersion)));
      if (Number.isFinite(info.syncGeneration)) endpoint.appliedSyncGeneration = Math.max(0, Math.round(Number(info.syncGeneration)));
      endpoint.lastSyncAt = nowIso();
    }
    const signatureSha = (info.signatureSha256 || "").trim().toLowerCase();
    if (/^[0-9a-f]{64}$/.test(signatureSha)) {
      endpoint.appliedSignatureSha256 = signatureSha;
      endpoint.appliedSignatureVersion = clip(info.signatureVersion || "", 80);
      endpoint.appliedSignatureAt = nowIso();
    }
    const yaraSha = (info.yaraSignatureSha256 || "").trim().toLowerCase();
    if (/^[0-9a-f]{64}$/.test(yaraSha)) {
      endpoint.appliedYaraSha256 = yaraSha;
      endpoint.appliedYaraVersion = clip(info.yaraSignatureVersion || "", 80);
    }
    this.store.updateEndpoint(endpoint);
    return { ok: true, syncGeneration: endpoint.syncGeneration || 0, update: this.signedAgentUpdate(endpoint), patchJobs: this.pendingPatchJobs(endpoint), patchScan: true };
  }

  updatePolicy(tenantId: string) {
    this.requireTenant(tenantId);
    const tenant = this.store.getTenant(tenantId);
    const targetVersion = (tenant?.targetVersion || loadProduct().version).trim() || loadProduct().version;
    return {
      autoUpdateEnabled: tenant?.autoUpdateEnabled !== false,
      paused: Boolean(tenant?.updatePaused),
      targetVersion,
      minVersion: tenant?.minVersion || "",
      serverVersion: loadProduct().version,
    };
  }

  setUpdatePolicy(tenantId: string, input: { autoUpdateEnabled?: boolean; paused?: boolean; targetVersion?: string; minVersion?: string }, actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role && actor.role !== "admin") throw new ServiceError(403, "Only an administrator can change the client update policy.");
    this.requireTenant(tenantId);
    const tenant = this.store.getTenant(tenantId);
    if (!tenant) throw new ServiceError(404, "That organization was not found.");
    if (typeof input.autoUpdateEnabled === "boolean") tenant.autoUpdateEnabled = input.autoUpdateEnabled;
    if (typeof input.paused === "boolean") tenant.updatePaused = input.paused;
    if (typeof input.targetVersion === "string" && input.targetVersion.trim()) tenant.targetVersion = clip(input.targetVersion, 40);
    if (typeof input.minVersion === "string") tenant.minVersion = clip(input.minVersion, 40);
    this.store.updateTenant(tenant);
    const policy = this.updatePolicy(tenantId);
    this.audit(tenantId, "", "agent.update.policy", "audit", actor.label, `Client update policy auto=${policy.autoUpdateEnabled} paused=${policy.paused} target=${policy.targetVersion}`, {}, deviceBlank());
    return policy;
  }

  requestUpdate(tenantId: string, endpointId: string, actor: Actor) {
    this.assertSyncRole(actor);
    this.requireTenant(tenantId);
    const policy = this.updatePolicy(tenantId);
    const targets = endpointId
      ? [this.ownedEndpoint(tenantId, endpointId)]
      : liveEndpoints(this.store.listEndpoints(tenantId)).filter((row) => row.agentVersion !== policy.targetVersion || (row.trayVersion && row.trayVersion !== policy.targetVersion));
    if (endpointId && targets[0]?.revokedAt) throw new ServiceError(409, "That computer was revoked.");
    const now = nowIso();
    for (const endpoint of targets) {
      endpoint.desiredVersion = policy.targetVersion;
      endpoint.updateRequestedAt = now;
      endpoint.updateStatus = "pending";
      endpoint.updateError = "";
      endpoint.syncRequestedAt = now;
      endpoint.syncGeneration = (endpoint.syncGeneration || 0) + 1;
      this.store.updateEndpoint(endpoint);
      this.audit(tenantId, endpoint.id, "agent.update.requested", "audit", actor.label, `Client update requested for ${endpoint.hostname} to ${policy.targetVersion}`, {}, deviceBlank());
    }
    return { requested: targets.length, updateRequestedAt: now, endpointIds: targets.map((row) => row.id), targetVersion: policy.targetVersion };
  }

  agentUpdateManifest(endpoint: Endpoint) {
    return this.signedAgentUpdate(endpoint);
  }

  agentUpdateBinary(endpoint: Endpoint, name: string) {
    this.touch(endpoint);
    return readUpdateBinary(name);
  }

  private signedAgentUpdate(endpoint: Endpoint): SignedUpdateManifest {
    const policy = this.updatePolicy(endpoint.tenantId);
    const body = buildUpdateManifest({
      tenantId: endpoint.tenantId,
      endpointId: endpoint.id,
      autoUpdateEnabled: policy.autoUpdateEnabled,
      paused: policy.paused,
      targetVersion: policy.targetVersion,
      desiredVersion: endpoint.desiredVersion || "",
      updateRequestedAt: endpoint.updateRequestedAt || "",
      minVersion: policy.minVersion,
    });
    return signUpdateManifest(body);
  }

  requestAccess(endpoint: Endpoint, input: { vendorId?: string; productId?: string; serial?: string; className?: string; name?: string; reason?: string; minutes?: number; clientRequestId?: string; subjectUpn?: string; subjectSid?: string; access?: "read" | "write" }) {
    const clientRequestId = clip(input.clientRequestId || "", 80);
    const existing = this.store.grantByClient(endpoint.id, clientRequestId);
    if (existing) return publicGrant(existing);
    const reason = clip(input.reason || "", 300);
    if (reason.length < 3) throw new ServiceError(400, "Add a short reason so an admin knows why this is needed.");
    const policy = this.policyForEndpoint(endpoint.id);
    if (policy && policy.document.jit.enabled === false) throw new ServiceError(400, "Temporary access is turned off for this computer.");
    const max = policy?.document.jit.maxMinutes || 240;
    const className = clip(input.className || "storage", 32).toLowerCase();
    const subjectUpn = clip(input.subjectUpn || "", 180);
    const subjectSid = clip(input.subjectSid || "", 180);
    if ((className === "storage" || className === "volume") && !subjectUpn && !subjectSid) throw new ServiceError(400, "Temporary USB storage access needs the person it is for.");
    this.rejectStarSubject(subjectUpn, subjectSid);
    const grant: Grant = {
      id: newId("gr"), tenantId: endpoint.tenantId, endpointId: endpoint.id,
      vendorId: norm(input.vendorId || ""), productId: norm(input.productId || ""), serial: clip(input.serial || "", 128),
      className, deviceName: clip(input.name || "USB device", 120),
      reason, minutes: Math.min(Math.max(input.minutes || 60, 15), max), status: "pending",
      requestedAt: nowIso(), decidedAt: "", expiresAt: "", approver: "", code: "", clientRequestId, expiryAudited: false,
      subjectUpn, subjectSid, access: input.access === "read" ? "read" : "write",
      requestedBy: subjectUpn || endpoint.consoleUser || "",
    };
    this.routeGrant(endpoint.tenantId, grant, policy?.document);
    this.queueApprovalNotice(grant, endpoint.hostname);
    this.store.insertGrant(grant);
    this.audit(endpoint.tenantId, endpoint.id, "jit.requested", "pending", subjectUpn || endpoint.hostname, reason, { grantId: grant.id }, grantDevice(grant));
    this.audit(endpoint.tenantId, endpoint.id, "jit.routed", "pending", grant.managerUpn || "security", grant.routeNote || grant.approvalRoute || "security", { grantId: grant.id }, grantDevice(grant));
    this.emitNotify(endpoint.tenantId, "exception.requested", `USB access requested on ${endpoint.hostname}`, { grantId: grant.id, requester: grant.subjectUpn || grant.requestedBy || "" });
    return publicGrant(grant);
  }

  endOwnGrant(endpoint: Endpoint, grantId: string) {
    this.expireGrants(endpoint.tenantId);
    const id = clip(grantId || "", 80);
    const grant = id ? this.store.getGrant(id) : undefined;
    if (!grant || grant.tenantId !== endpoint.tenantId || grant.endpointId !== endpoint.id) {
      throw new ServiceError(404, "That request was not found.");
    }
    if (grant.status !== "approved" || !grant.expiresAt || Date.parse(grant.expiresAt) <= Date.now()) {
      throw new ServiceError(400, "That temporary access is not active.");
    }
    grant.status = "expired";
    grant.expiryAudited = true;
    grant.code = "";
    grant.expiresAt = nowIso();
    this.store.updateGrant(grant);
    endpoint.syncGeneration = (endpoint.syncGeneration || 0) + 1;
    endpoint.syncRequestedAt = nowIso();
    this.store.updateEndpoint(endpoint);
    this.audit(endpoint.tenantId, endpoint.id, "jit.ended", "block", endpoint.hostname, "Temporary access ended early", { grantId: grant.id }, grantDevice(grant));
    this.emitNotify(endpoint.tenantId, "exception.ended", "Temporary access ended early", { grantId: grant.id });
    return publicGrant(grant);
  }

  private endpointAccessRequests(endpoint: Endpoint) {
    return this.store.listGrants(endpoint.tenantId)
      .filter((grant) => grant.endpointId === endpoint.id)
      .sort((a, b) => b.requestedAt.localeCompare(a.requestedAt))
      .slice(0, 20)
      .map((grant) => ({
        id: grant.id,
        status: grant.status,
        vendorId: grant.vendorId,
        productId: grant.productId,
        serial: grant.serial,
        className: grant.className,
        name: grant.deviceName,
        reason: grant.reason,
        minutes: grant.minutes,
        access: grant.access || "write",
        requestedAt: grant.requestedAt,
        decidedAt: grant.decidedAt,
        expiresAt: grant.expiresAt,
        decisionComment: grant.decisionComment || "",
      }));
  }

  reportUnlock(endpoint: Endpoint, input: { code?: string; vendorId?: string; productId?: string; serial?: string; className?: string }) {
    if (unlockLimited(endpoint.id)) throw new ServiceError(429, "Too many unlock attempts. Wait a few minutes and try again.");
    const checked = verifyToken(publicKeyRaw(), {
      endpointId: endpoint.id,
      vendorId: input.vendorId || "",
      productId: input.productId || "",
      serial: input.serial || "",
      className: input.className || "storage",
    }, input.code || "", Math.floor(Date.now() / 1000));
    if (!checked.ok) {
      noteUnlockFailure(endpoint.id);
      throw new ServiceError(400, checked.reason);
    }
    if (!rememberNonce(endpoint.id, checked.nonce)) {
      noteUnlockFailure(endpoint.id);
      throw new ServiceError(400, "That code was already used.");
    }
    for (const grant of this.store.listGrants(endpoint.tenantId)) {
      if (grant.endpointId === endpoint.id && grant.code) {
        grant.code = "";
        this.store.updateGrant(grant);
      }
    }
    this.audit(endpoint.tenantId, endpoint.id, "jit.unlocked", "allow", endpoint.hostname, "Offline unlock code used", {}, {
      vendorId: norm(input.vendorId || ""), productId: norm(input.productId || ""), serial: clip(input.serial || "", 128),
      class: clip(input.className || "storage", 32), name: "",
    });
    return { ok: true, expiresAt: new Date(checked.exp * 1000).toISOString() };
  }

  private async activate(grant: Grant, minutes: number, actor: string) {
    const endpoint = this.store.getEndpoint(grant.endpointId);
    if (!endpoint) throw new ServiceError(404, "That computer was not found.");
    const expiryUnix = Math.floor(Date.now() / 1000) + minutes * 60;
    grant.status = "approved";
    grant.minutes = minutes;
    grant.decidedAt = nowIso();
    grant.expiresAt = new Date(expiryUnix * 1000).toISOString();
    grant.approver = actor;
    grant.code = issueToken({
      endpointId: endpoint.id, subjectUpn: grant.subjectUpn || "", subjectSid: grant.subjectSid || "",
      vendorId: grant.vendorId, productId: grant.productId, serial: grant.serial, className: grant.className, exp: expiryUnix,
    });
    this.store.updateGrant(grant);
    this.audit(grant.tenantId, grant.endpointId, "jit.approved", "allow", actor, `Approved for ${minutes} minutes`, { grantId: grant.id }, grantDevice(grant));
    this.emitNotify(grant.tenantId, "exception.approved", `Approved USB access for ${minutes} minutes`, { grantId: grant.id });
    return { ...publicGrant(grant), code: grant.code };
  }

  private rejectStarSubject(upn: string, sid: string) {
    if (upn.trim() === "*" || sid.trim() === "*") throw new ServiceError(400, "A grant subject cannot be *.");
  }

  private assertNotAuditor(actor: Actor) {
    if (actor.role === "auditor" || actor.role === "requester" || actor.role === "viewer") throw new ServiceError(403, "Your account does not have the USB Control role for this action.");
  }

  private assertAdmin(actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role && actor.role !== "admin") throw new ServiceError(403, "Only an administrator can change Purview labels.");
  }

  private assertPatchOperator(actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role && actor.role !== "admin" && actor.role !== "operator") {
      throw new ServiceError(403, "Only an administrator or operator can import or deploy catalog packages.");
    }
  }

  private assertSyncRole(actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role !== "admin" && actor.role !== "approver") throw new ServiceError(403, "Your account does not have the USB Control role for this action.");
  }

  private expectedPolicy(endpoint: Endpoint) {
    const resolved = this.policyResolution(endpoint);
    const policy = resolved.policy;
    const document = completePolicy(policy?.document || emptyPolicy());
    const version = policy?.version || 1;
    const policyId = policy?.id || "";
    const syncGeneration = endpoint.syncGeneration || 0;
    return { version, policyId, policyName: policy?.name || "", document, hash: policyFingerprint({ policyId, version, syncGeneration, document }), source: resolved.source, matched: resolved.matched };
  }

  private assertNotSelf(actor: Actor, upn: string, sid: string) {
    const subjectUpn = upn.trim().toLowerCase();
    const subjectSid = sid.trim().toLowerCase();
    const own = [actor.email, actor.upn, actor.memberId, actor.sid].map((value) => (value || "").trim().toLowerCase()).filter(Boolean);
    if ((subjectUpn && own.includes(subjectUpn)) || (subjectSid && own.includes(subjectSid))) {
      throw new ServiceError(403, "You cannot approve access for your own account.");
    }
  }

  private actorIsAdmin(tenantId: string, actor: Actor): boolean {
    if (actor.role === "admin") return true;
    const access = this.accessFor(tenantId, actor);
    return access.bootstrapAdmin || access.role === "admin";
  }

  private async assertApprover(tenantId: string, endpointId: string, actor: Actor, stage: "preview" | "production") {
    if (this.actorIsAdmin(tenantId, actor)) return;
    const policy = this.policyForEndpoint(endpointId);
    const groupId = policy?.document.jit.approverGroupId || "";
    if (!groupId) throw new ServiceError(403, "Set an approvers group before temporary access can be approved.");
    const tenant = this.requireTenant(tenantId);
    const mode = directoryMode(stage, tenant.entraTenantId, tenant.adBaseDn || "");
    if (!actor.memberId && !actor.email) {
      throw new ServiceError(403, "Sign in to approve this. Only the approvers group can allow temporary access.");
    }
    const allowed = await memberOfGroup(tenant.entraTenantId, groupId, actor.memberId, mode, tenant.adBaseDn || "", actor.email);
    if (!allowed) throw new ServiceError(403, "Only people in the approvers group can allow temporary access.");
  }

  private policyForEndpoint(endpointId: string): StoredPolicy | undefined {
    const endpoint = this.store.getEndpoint(endpointId);
    if (!endpoint) return undefined;
    return this.policyResolution(endpoint).policy;
  }

  private policyResolution(endpoint: Endpoint) {
    return resolvePolicyWithReason(this.store.listPolicies(endpoint.tenantId), this.endpointFacts(endpoint), endpoint.assignedPolicyId || "");
  }

  private endpointFacts(endpoint: Endpoint) {
    const observed = observedClientIp(endpoint.clientIp || "");
    return {
      groupIds: endpoint.groupIds || [],
      intune: endpoint.intune,
      hostname: endpoint.hostname,
      os: endpoint.os,
      osVersion: endpoint.osVersion,
      domain: this.verifiedDomain(endpoint),
      ipAddresses: observed ? [observed] : [],
      tags: endpoint.tags || [],
    };
  }

  /** Domain targeting uses directory-backed membership only. Heartbeat domain is informational. */
  private verifiedDomain(endpoint: Endpoint): string {
    const tenant = this.store.getTenant(endpoint.tenantId);
    if (endpoint.entraDeviceId && tenant?.entraTenantId) return tenant.entraTenantId;
    if ((endpoint.groupIds || []).length > 0 && tenant?.adBaseDn) return tenant.adBaseDn;
    return "";
  }

  setEndpointTags(tenantId: string, endpointId: string, tags: string[], actor: Actor) {
    this.assertNotAuditor(actor);
    this.requirePermission(tenantId, actor, "endpoints:manage", this.scopeTargetForEndpoint(tenantId, endpointId));
    const endpoint = this.ownedEndpoint(tenantId, endpointId);
    endpoint.tags = tags.map((item) => clip(String(item), 64)).filter(Boolean).slice(0, 32);
    this.store.updateEndpoint(endpoint);
    this.audit(tenantId, endpoint.id, "endpoint.tags", "allow", actor.label, `Updated tags for ${endpoint.hostname}`, {}, deviceBlank());
    return { endpointId: endpoint.id, tags: endpoint.tags };
  }

  assignEndpointPolicy(tenantId: string, endpointId: string, policyId: string, actor: Actor) {
    this.assertNotAuditor(actor);
    const endpoint = this.ownedEndpoint(tenantId, endpointId);
    if (endpoint.revokedAt) throw new ServiceError(409, "That computer was revoked.");
    const wanted = policyId.trim();
    if (wanted) {
      const policy = this.ownedPolicy(tenantId, wanted);
      if (policy.archived) throw new ServiceError(400, "That policy is archived.");
      endpoint.assignedPolicyId = policy.id;
    } else {
      endpoint.assignedPolicyId = "";
    }
    endpoint.syncRequestedAt = nowIso();
    endpoint.syncGeneration = (endpoint.syncGeneration || 0) + 1;
    this.store.updateEndpoint(endpoint);
    const label = wanted ? this.store.getPolicy(wanted)?.name || wanted : "automatic scope";
    this.audit(tenantId, endpoint.id, "endpoint.policy_assigned", "allow", actor.label, `Assigned ${label} to ${endpoint.hostname}`, {}, deviceBlank());
    return { endpointId: endpoint.id, assignedPolicyId: endpoint.assignedPolicyId || "", expectedPolicyId: this.expectedPolicy(endpoint).policyId };
  }

  addException(tenantId: string, policyId: string, input: ExceptionInput, actor: Actor): { policy: StoredPolicy; already: boolean } {
    const policy = this.ownedPolicy(tenantId, policyId);
    const document = completePolicy(policy.document);
    const row = this.exceptionFrom(input, actor);
    if (row.kind === "device") {
      const vendor = norm(row.vendorId);
      const product = norm(row.productId);
      const existing = document.exceptions.find((item) => item.kind === "device" && norm(item.vendorId) === vendor && norm(item.productId) === product && item.serial === row.serial);
      if (existing) return { policy, already: true };
    }
    document.exceptions.push(row);
    const problem = validateDocument(document);
    if (problem) throw new ServiceError(400, problem);
    policy.document = document;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `${row.kind} exception: ${row.reason}`);
    this.audit(tenantId, row.endpointId, "exception.created", row.access === "deny" ? "block" : "allow", actor.label, `${row.kind} exception: ${row.reason}`, { ruleId: row.id }, exceptionDevice(row));
    this.emitNotify(tenantId, "exception.requested", `${row.kind} exception requested`, { exceptionId: row.id, policyId });
    if (row.scanExempt) this.audit(tenantId, row.endpointId, "exception.scan_exempt", "allow", actor.label, `Scan exempt: ${row.reason}`, { ruleId: row.id }, exceptionDevice(row));
    return { policy, already: false };
  }

  removeException(tenantId: string, policyId: string, exceptionId: string, actor: Actor) {
    const policy = this.ownedPolicy(tenantId, policyId);
    const document = completePolicy(policy.document);
    const removed = document.exceptions.find((item) => item.id === exceptionId);
    document.exceptions = document.exceptions.filter((item) => item.id !== exceptionId);
    policy.document = document;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, removed ? `Removed ${removed.kind} exception` : "Removed an exception");
    if (removed) this.audit(tenantId, removed.endpointId, "exception.removed", "block", actor.label, `Removed ${removed.kind} exception: ${removed.reason}`, { ruleId: removed.id }, exceptionDevice(removed));
    return policy;
  }

  recordUsage(endpoint: Endpoint, records: { observedAt?: string; vendorId?: string; productId?: string; serial?: string; bytes?: number; access?: string }[]) {
    const user = endpoint.consoleUser || "unknown";
    let stored = 0;
    for (const row of (records || []).slice(0, 50)) {
      const item: UsageRow = {
        id: newId("use"),
        at: clip(row.observedAt || nowIso(), 40),
        user,
        computer: endpoint.hostname,
        vendorId: norm(row.vendorId || ""),
        productId: norm(row.productId || ""),
        serial: clip(row.serial || "", 128),
        bytes: Math.max(0, Math.min(Number(row.bytes) || 0, Number.MAX_SAFE_INTEGER)),
        access: row.access === "write" ? "write" : "read",
      };
      this.store.putRecord({ id: item.id, tenantId: endpoint.tenantId, kind: "usage", json: item });
      this.audit(endpoint.tenantId, endpoint.id, "storage.used", item.access, user, JSON.stringify({ user, computer: endpoint.hostname, bytes: item.bytes, access: item.access }), {}, {
        vendorId: item.vendorId, productId: item.productId, serial: item.serial, class: "storage", name: "",
      });
      stored += 1;
    }
    return { stored };
  }

  usageReport(tenantId: string, query: { from?: string; to?: string; user?: string } = {}) {
    this.requireTenant(tenantId);
    const rows = this.store.listRecords(tenantId, "usage").map((row) => row.json as UsageRow);
    const filtered = filterUsage(rows, query);
    return { rows: filtered, top: topUsers(filtered), csv: usageCsv(filtered) };
  }

  scheduleUsage(tenantId: string, actor: Actor, query: { from?: string; to?: string; user?: string }) {
    const report = this.usageReport(tenantId, query);
    const row = { id: newId("sch"), from: query.from || "", to: query.to || "", user: query.user || "", csv: report.csv, createdAt: nowIso(), owner: actor.label, nextAt: query.to || nowIso() };
    this.store.putRecord({ id: row.id, tenantId, kind: "usage-schedule", json: row });
    return row;
  }

  dashboard(tenantId: string, query: { from?: string; to?: string } = {}) {
    this.requireTenant(tenantId);
    const range = { from: query.from, to: query.to };
    if (query.from || query.to) {
      try {
        this.store.investigateEvents(tenantId, { from: query.from, to: query.to, limit: 1 });
      } catch (error) {
        if (error instanceof DateRangeError) throw new ServiceError(400, error.message);
        throw error;
      }
    }
    this.maintainFleet(tenantId);
    this.ensureRollups(tenantId);
    const endpoints = liveEndpoints(this.store.listEndpoints(tenantId));
    const names = new Map(endpoints.map((row) => [row.id, row.hostname]));
    const summary = this.reportFromRollups(tenantId, range, endpoints, names) || summarize(this.reportEvents(tenantId, range), endpoints, names);
    return { summary, csv: reportCsv(summary) };
  }

  noteSignIn(email: string) {
    const upn = clip(email || "", 180);
    if (!upn) return;
    for (const tenant of this.store.listTenants()) {
      const directory = this.store.getDirectory(tenant.id);
      const known = (directory?.users || []).some((user) => user.upn.toLowerCase() === upn.toLowerCase());
      if (!known && groupsForIdentity(directory, { upn }).length === 0) continue;
      this.audit(tenant.id, "", "admin.signin", "allow", upn, `Signed in ${upn}`, {}, deviceBlank());
    }
  }

  reviewState(tenantId: string) {
    this.requireTenant(tenantId);
    const campaigns = this.campaigns(tenantId).map((campaign) => this.tickCampaign(tenantId, campaign));
    return { campaigns, precedence: "Explicit deny wins, then an exception that allows access, then a group rule, then the default." };
  }

  startReview(tenantId: string, actor: Actor, input: { name?: string; days?: number; autoRevoke?: boolean } = {}) {
    this.requireTenant(tenantId);
    const open = this.campaigns(tenantId).find((campaign) => campaign.status === "open");
    if (open) return this.tickCampaign(tenantId, open);
    const now = Date.now();
    const days = Math.min(Math.max(input.days || 90, 1), 365);
    const items = this.reviewItems(tenantId, now);
    const campaign: Campaign = {
      id: newId("rev"),
      name: clip(input.name || "Quarterly USB access review", 80),
      startedAt: new Date(now).toISOString(),
      dueAt: new Date(now + days * 86400000).toISOString(),
      status: "open",
      autoRevoke: input.autoRevoke === true,
      remindedAt: "",
      items,
    };
    this.store.putRecord({ id: campaign.id, tenantId, kind: "review", json: campaign });
    this.audit(tenantId, "", "access.review.started", "allow", actor.label, `${campaign.name} covers ${items.length} grants`, {}, deviceBlank());
    return campaign;
  }

  decideReview(tenantId: string, actor: Actor, input: { campaignId: string; itemId: string; decision: "certified" | "revoked"; reason: string; denyUser?: boolean }) {
    const campaign = this.campaigns(tenantId).find((item) => item.id === input.campaignId);
    if (!campaign || campaign.status !== "open") throw new ServiceError(404, "That review was not found.");
    const item = campaign.items.find((row) => row.id === input.itemId);
    if (!item || item.decision !== "pending") throw new ServiceError(400, "That person is no longer waiting.");
    const reason = clip(input.reason || "", 300);
    if (reason.length < 3) throw new ServiceError(400, "Add a short reason.");
    this.applyReview(tenantId, actor, campaign, item, input.decision, reason, input.denyUser !== false);
    if (!campaign.items.some((row) => row.decision === "pending")) campaign.status = "closed";
    this.store.putRecord({ id: campaign.id, tenantId, kind: "review", json: campaign });
    return campaign;
  }

  private ownedPolicy(tenantId: string, policyId: string) {
    this.requireTenant(tenantId);
    const policy = this.store.getPolicy(policyId);
    if (!policy || policy.tenantId !== tenantId) throw new ServiceError(404, "That policy was not found.");
    this.ensurePolicyVersion(policy);
    return policy;
  }

  private ownedGrant(tenantId: string, grantId: string) {
    this.requireTenant(tenantId);
    const grant = this.store.getGrant(grantId);
    if (!grant || grant.tenantId !== tenantId) throw new ServiceError(404, "That request was not found.");
    return grant;
  }

  private ownedEndpoint(tenantId: string, endpointId: string) {
    this.requireTenant(tenantId);
    const endpoint = this.store.getEndpoint(endpointId);
    if (!endpoint || endpoint.tenantId !== tenantId) throw new ServiceError(404, "That computer was not found.");
    return endpoint;
  }

  private applyDirectory(tenantId: string, snapshot: DirectorySnapshot) {
    for (const endpoint of this.store.listEndpoints(tenantId)) {
      const pinned = endpoint.entraDeviceId
        ? snapshot.intuneDevices.find((device) => device.entraDeviceId === endpoint.entraDeviceId)
        : undefined;
      const match = pinned || snapshot.intuneDevices.find((device) => !endpoint.entraDeviceId && device.name.toLowerCase() === endpoint.hostname.toLowerCase());
      if (match) {
        endpoint.intune = match.compliance;
        if (!endpoint.entraDeviceId && match.entraDeviceId) endpoint.entraDeviceId = match.entraDeviceId;
      } else if (!endpoint.sample) {
        endpoint.intune = "not_enrolled";
      }
      endpoint.groupIds = matchingGroupIds(snapshot.groups, endpoint);
      this.store.updateEndpoint(endpoint);
    }
  }

  private maybeDailySyncSummary(tenantId: string, detail: string) {
    const day = nowIso().slice(0, 10);
    const id = `dirsum_${tenantId}_${day}`;
    if (this.store.listRecords(tenantId, "directory-sync-summary").some((row) => row.id === id)) return;
    this.store.putRecord({ id, tenantId, kind: "directory-sync-summary", json: { day, detail } });
    this.audit(tenantId, "", "directory.sync_summary", "audit", "system", `Daily directory sync summary ${detail}`, {}, deviceBlank());
  }

  private expireGrants(tenantId: string) {
    for (const grant of this.store.listGrants(tenantId)) {
      if (grant.status === "approved" && grant.expiresAt && Date.parse(grant.expiresAt) <= Date.now() && !grant.expiryAudited) {
        grant.status = "expired";
        grant.expiryAudited = true;
        grant.code = "";
        this.store.updateGrant(grant);
        this.audit(tenantId, grant.endpointId, "jit.expired", "block", "system", "Temporary access ended", { grantId: grant.id }, grantDevice(grant));
        this.emitNotify(tenantId, "exception.ended", "Temporary access expired", { grantId: grant.id });
      }
    }
  }

  private expireExceptions(tenantId: string) {
    for (const policy of this.store.listPolicies(tenantId)) {
      const document = completePolicy(policy.document);
      let changed = false;
      for (const item of document.exceptions) {
        if (!item.expiresAt || item.expiryNoted || Date.parse(item.expiresAt) > Date.now()) continue;
        item.expiryNoted = true;
        changed = true;
        this.audit(tenantId, item.endpointId, "exception.expired", "block", item.owner || "policy", `${item.kind} exception ended: ${item.reason}`, { ruleId: item.id }, exceptionDevice(item));
      }
      if (changed) {
        policy.document = document;
        policy.version += 1;
        policy.updatedAt = nowIso();
        this.writePolicy(policy, "system", "Noted expired exceptions");
      }
    }
  }

  private noteExceptionChanges(tenantId: string, before: AccessException[], after: AccessException[], actor: string) {
    const previous = new Map(before.map((item) => [item.id, item]));
    const next = new Map(after.map((item) => [item.id, item]));
    for (const item of after) {
      const prior = previous.get(item.id);
      if (!prior) {
        this.audit(tenantId, item.endpointId, "exception.created", item.access === "deny" ? "block" : "allow", actor, `${item.kind} exception: ${item.reason}`, { ruleId: item.id }, exceptionDevice(item));
        if (item.scanExempt) this.audit(tenantId, item.endpointId, "exception.scan_exempt", "allow", actor, `Scan exempt: ${item.reason}`, { ruleId: item.id }, exceptionDevice(item));
        continue;
      }
      if (JSON.stringify(prior) !== JSON.stringify(item)) {
        this.audit(tenantId, item.endpointId, "exception.updated", item.access === "deny" ? "block" : "allow", actor, `${item.kind} exception: ${item.reason}`, { ruleId: item.id }, exceptionDevice(item));
        if (item.scanExempt && !prior.scanExempt) this.audit(tenantId, item.endpointId, "exception.scan_exempt", "allow", actor, `Scan exempt: ${item.reason}`, { ruleId: item.id }, exceptionDevice(item));
      }
    }
    for (const item of before) {
      if (!next.has(item.id)) this.audit(tenantId, item.endpointId, "exception.removed", "block", actor, `Removed ${item.kind} exception: ${item.reason}`, { ruleId: item.id }, exceptionDevice(item));
    }
  }

  private exceptionFrom(input: ExceptionInput, actor: Actor): AccessException {
    const kind = input.kind === "device" || input.kind === "computer" ? input.kind : "user";
    const access = input.access === "read" || input.access === "deny" ? input.access : "allow";
    return {
      id: newId("ex"),
      kind,
      access,
      upn: clip(input.upn || "", 180),
      sid: clip(input.sid || "", 180),
      vendorId: norm(input.vendorId || ""),
      productId: norm(input.productId || ""),
      serial: clip(input.serial || "", 64),
      limitGroupIds: (input.limitGroupIds || []).map((id) => clip(id, 80)).filter(Boolean).slice(0, 20),
      limitUsers: (input.limitUsers || []).map((id) => clip(id, 180)).filter(Boolean).slice(0, 20),
      endpointId: clip(input.endpointId || "", 80),
      hostname: clip(input.hostname || "", 120),
      scanExempt: Boolean(input.scanExempt) && kind === "device",
      encryptionExempt: Boolean(input.encryptionExempt) && kind === "device" && actor.role !== "approver",
      owner: clip(input.owner || actor.label, 120),
      reason: clip(input.reason || "", 300),
      expiresAt: input.noExpiry ? "" : (input.expiresAt && Number.isFinite(Date.parse(input.expiresAt)) ? input.expiresAt : new Date(Date.now() + 90 * 86400000).toISOString()),
      createdAt: nowIso(),
      expiryNoted: false,
    };
  }

  private assertStorageGrant(grant: Grant) {
    if (grant.className !== "storage" && grant.className !== "volume") return;
    if (!grant.subjectUpn && !grant.subjectSid) throw new ServiceError(400, "Temporary USB storage access needs the person it is for.");
    const endpoint = this.store.getEndpoint(grant.endpointId);
    const policy = this.policyForEndpoint(grant.endpointId);
    const directory = this.store.getDirectory(grant.tenantId);
    const identity = resolveIdentity(directory, { upn: grant.subjectUpn, sid: grant.subjectSid });
    const decision = decideStorage({
      policy: completePolicy(policy?.document || emptyPolicy()),
      user: identity
        ? { upn: identity.upn, sid: identity.sid, groupIds: identity.groupIds }
        : { upn: grant.subjectUpn || "", sid: grant.subjectSid || "", groupIds: [], unresolved: true },
      device: { vendorId: grant.vendorId, productId: grant.productId, serial: grant.serial },
      computer: { endpointId: grant.endpointId, hostname: endpoint?.hostname || "" },
      grants: [],
      now: Date.now(),
    });
    if (decision.tier === "deny") throw new ServiceError(400, "An explicit deny already covers this person. Temporary access cannot override it.");
  }

  private campaigns(tenantId: string): Campaign[] {
    return this.store.listRecords(tenantId, "review").map((row) => row.json as Campaign);
  }

  private reviewItems(tenantId: string, now: number): ReviewDraft[] {
    const directory = this.store.getDirectory(tenantId);
    const users = (directory?.users || []).map((user) => ({ ...user, groupIds: groupsForIdentity(directory, user) }));
    return peopleWithAccess({
      users,
      groups: directory?.groups || [],
      policies: this.store.listPolicies(tenantId).map((policy) => ({ id: policy.id, name: policy.name, document: completePolicy(policy.document) })),
      grants: this.store.listGrants(tenantId),
      now,
    });
  }

  private tickCampaign(tenantId: string, campaign: Campaign): Campaign {
    const clock = reviewClock(campaign, Date.now());
    let changed = false;
    if (clock.remind) {
      campaign.remindedAt = nowIso();
      changed = true;
      this.audit(tenantId, "", "access.review.reminder", "audit", "system", `${campaign.name} is still open`, {}, deviceBlank());
    }
    for (const id of clock.revokeIds) {
      const item = campaign.items.find((row) => row.id === id);
      if (!item) continue;
      this.applyReview(tenantId, { label: "system", kind: "key", memberId: "", stage: "production" }, campaign, item, "revoked", "No response", true);
      changed = true;
    }
    if (!campaign.items.some((row) => row.decision === "pending")) {
      campaign.status = "closed";
      changed = true;
    }
    if (changed) this.store.putRecord({ id: campaign.id, tenantId, kind: "review", json: campaign });
    return campaign;
  }

  private applyReview(tenantId: string, actor: Actor, campaign: Campaign, item: ReviewDraft, decision: "certified" | "revoked", reason: string, denyUser: boolean) {
    item.decision = decision;
    item.reason = reason;
    item.reviewer = actor.label;
    if (decision === "certified") {
      this.audit(tenantId, "", "access.review.certified", "allow", actor.label, `${item.person}: ${reason}`, { ruleId: item.sourceId }, deviceBlank());
      return;
    }
    const plan = planRevocation(item, denyUser);
    for (const policy of this.store.listPolicies(tenantId)) {
      const document = completePolicy(policy.document);
      let changed = false;
      if (plan.removeExceptionIds.includes(item.sourceId) || (item.policyId && item.policyId !== policy.id)) {
        const next = document.exceptions.filter((exception) => !(plan.removeExceptionIds.includes(exception.id) && (!item.policyId || policy.id === item.policyId)));
        if (next.length !== document.exceptions.length) {
          document.exceptions = next;
          changed = true;
        }
      }
      if (plan.stripUser && policy.id === item.policyId) {
        document.exceptions = document.exceptions.flatMap((exception) => {
          if (exception.id !== plan.stripUser?.exceptionId) return [exception];
          changed = true;
          const limitUsers = exception.limitUsers.filter((value) => value.toLowerCase() !== plan.stripUser?.upn.toLowerCase());
          if (limitUsers.length === 0 && exception.limitGroupIds.length === 0) return [];
          return [{ ...exception, limitUsers }];
        });
      }
      if (changed) {
        policy.document = document;
        policy.version += 1;
        policy.updatedAt = nowIso();
        this.writePolicy(policy, "system", "Applied an access review change");
      }
    }
    for (const grantId of plan.expireGrantIds) {
      const grant = this.store.getGrant(grantId);
      if (!grant || grant.tenantId !== tenantId) continue;
      grant.status = "expired";
      grant.expiresAt = nowIso();
      grant.expiryAudited = true;
      grant.code = "";
      this.store.updateGrant(grant);
    }
    if (plan.deny) {
      const policy = this.store.listPolicies(tenantId).find((row) => row.id === item.policyId) || this.baselinePolicy(tenantId);
      this.addException(tenantId, policy.id, { kind: "user", access: "deny", upn: plan.deny.upn, sid: plan.deny.sid, reason, owner: actor.label }, actor);
    }
    const owner = item.groupOwner ? ` Group owner: ${item.groupOwner}.` : "";
    this.audit(tenantId, "", "access.review.revoked", "block", actor.label, `${item.person}: ${reason}.${owner}`, { ruleId: item.sourceId, grantId: item.source === "jit" ? item.sourceId : "" }, deviceBlank());
  }

  private touch(endpoint: Endpoint) {
    endpoint.lastSeenAt = nowIso();
    this.store.updateEndpoint(endpoint);
  }

  private audit(tenantId: string, endpointId: string, type: string, decision: string, actor: string, detail: string, ids: { ruleId?: string; grantId?: string }, device: { vendorId: string; productId: string; serial: string; class: string; name: string }, observedAt = nowIso(), clientEventId = "", source: "agent" | "server" = "server", names: { policyId?: string; policyName?: string; ruleName?: string } = {}): StoredEvent {
    const last = this.store.lastEvent(tenantId);
    const body: ChainBody = {
      seq: last ? last.seq + 1 : 1,
      recordedAt: nowIso(),
      observedAt,
      tenantId,
      endpointId,
      type,
      decision,
      ruleId: ids.ruleId || "",
      detail,
      actor,
      vendorId: device.vendorId,
      productId: device.productId,
      serial: device.serial,
      class: device.class,
      deviceName: device.name,
      grantId: ids.grantId || "",
      source,
    };
    const sealed = seal(last?.hash || GENESIS, body);
    const stored = { ...sealed, clientEventId, policyId: names.policyId || "", policyName: names.policyName || "", ruleName: names.ruleName || "", repeatCount: 1, lastObservedAt: observedAt };
    this.store.insertEvent(stored);
    if (siemEnabled() || this.enabledDestinations(tenantId).length > 0) {
      this.store.putRecord({
        id: newId("siem"), tenantId, kind: "siem",
        json: { attempt: 0, state: "retry", nextAt: nowIso(), event: toSiem(stored) } satisfies SiemJob,
      });
      void this.flushSiem().catch(() => undefined);
    }
    return stored;
  }

  /** Sends queued SIEM rows whose backoff has elapsed. Nothing is dialed unless a destination is configured. */
  async flushSiem(options: { env?: NodeJS.ProcessEnv; transport?: SiemTransport; now?: number } = {}): Promise<{ sent: number; dead: number }> {
    const env = options.env || process.env;
    const transport = options.transport || liveSiemTransport(env);
    const now = options.now ?? Date.now();
    let sent = 0;
    let dead = 0;
    for (const tenant of this.store.listTenants()) {
      const destinations = this.enabledDestinations(tenant.id);
      if (!siemEnabled(env) && destinations.length === 0) continue;
      for (const row of this.store.listRecords(tenant.id, "siem")) {
        const job = row.json as SiemJob;
        if (!job || job.state === "sent" || job.state === "dead") continue;
        if (Date.parse(job.nextAt) > now) continue;
        let ok = true;
        if (siemEnabled(env)) ok = await deliverSiem(job.event, env, transport);
        for (const destination of destinations) {
          const delivered = await deliverDestination(job.event, destination, this.destinationTransport(destination, transport));
          this.rememberDestinationResult(destination, delivered);
          if (!delivered) ok = false;
        }
        if (!siemEnabled(env) && destinations.length === 0) ok = false;
        const attempt = (job.attempt || 0) + 1;
        const state = deliveryState(attempt, ok);
        const next: SiemJob = { attempt, state, nextAt: new Date(now + backoffMs(attempt)).toISOString(), event: job.event };
        this.store.putRecord({ id: row.id, tenantId: row.tenantId, kind: row.kind, json: next });
        if (state === "sent") sent += 1;
        if (state === "dead") dead += 1;
      }
    }
    return { sent, dead };
  }

  archivePolicy(tenantId: string, policyId: string, actor: Actor) {
    this.assertNotAuditor(actor);
    const policy = this.ownedPolicy(tenantId, policyId);
    const live = this.store.listPolicies(tenantId).filter((item) => !item.archived && item.document.scope.kind === "all");
    if (policy.document.scope.kind === "all" && live.length <= 1 && live.some((item) => item.id === policy.id)) {
      throw new ServiceError(400, "The baseline policy stays in place. Add another policy before archiving this one.");
    }
    policy.archived = true;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `Archived ${policy.name}`);
    this.audit(tenantId, "", "policy.archived", "allow", actor.label, `Archived ${policy.name}`, {}, deviceBlank());
    this.emitNotify(tenantId, "policy.updated", `Archived ${policy.name}`, { policyId: policy.id, version: policy.version });
    return policy;
  }

  simulate(tenantId: string, input: { policyId?: string; user?: { upn?: string; sid?: string; groupIds?: string[] }; device?: Device; endpointId?: string; at?: string; hostname?: string; ipAddress?: string; tags?: string[]; os?: string; domain?: string }, actor: Actor) {
    this.requireTenant(tenantId);
    const endpoint = input.endpointId ? this.ownedEndpoint(tenantId, input.endpointId) : this.store.listEndpoints(tenantId)[0];
    const facts = {
      groupIds: endpoint?.groupIds || [],
      intune: endpoint?.intune || "unknown" as const,
      hostname: input.hostname || endpoint?.hostname || "",
      os: input.os || endpoint?.os || "",
      osVersion: endpoint?.osVersion || "",
      domain: input.domain || endpoint?.domain || "",
      ipAddresses: input.ipAddress ? [input.ipAddress] : (endpoint ? this.endpointFacts(endpoint).ipAddresses : []),
      tags: input.tags || endpoint?.tags || [],
    };
    const resolved = input.policyId
      ? { policy: this.ownedPolicy(tenantId, input.policyId), source: "manual" as const, matched: ["selected policy"] }
      : resolvePolicyWithReason(this.store.listPolicies(tenantId), facts, endpoint?.assignedPolicyId || "");
    const policy = resolved.policy || (endpoint ? this.policyForEndpoint(endpoint.id) : this.store.listPolicies(tenantId)[0]);
    if (!policy) throw new ServiceError(404, "That policy was not found.");
    const document = completePolicy(policy.document);
    const directory = this.store.getDirectory(tenantId);
    const identity = resolveIdentity(directory, { upn: input.user?.upn, sid: input.user?.sid });
    const device = input.device || { vendorId: "", productId: "", serial: "", class: "storage" };
    const at = input.at && Number.isFinite(Date.parse(input.at)) ? Date.parse(input.at) : Date.now();
    const grants = this.store.listGrants(tenantId).filter((grant) => grant.status === "approved" && (!endpoint || grant.endpointId === endpoint.id)).map((grant) => ({
      id: grant.id, upn: grant.subjectUpn, sid: grant.subjectSid, vendorId: grant.vendorId, productId: grant.productId,
      serial: grant.serial, class: grant.className, access: grant.access, expiresAt: grant.expiresAt,
    }));
    const result = effectiveAccess({
      policy: document,
      user: identity
        ? { upn: identity.upn, sid: identity.sid, groupIds: identity.groupIds, riskLevel: identity.riskLevel, objectId: identity.objectId }
        : { upn: input.user?.upn || "", sid: input.user?.sid || "", groupIds: input.user?.groupIds || [], unresolved: true, riskLevel: "unknown" },
      device,
      computer: { endpointId: endpoint?.id || "", hostname: facts.hostname, compliance: endpoint?.intune || "unknown", patch: endpoint ? this.endpointPatchPosture(endpoint) : undefined, posture: endpoint ? this.endpointPatchPosture(endpoint).flags : [], ipAddresses: facts.ipAddresses, tags: facts.tags },
      grants,
      now: at,
    });
    const names = resolveNames({ policyId: policy.id, policyName: policy.name, ruleId: result.winningRuleId || result.decision.ruleId, ruleName: "" }, [policy]);
    this.audit(tenantId, endpoint?.id || "", "policy.simulated", result.decision.action, actor.label, result.decision.reason, { ruleId: result.winningRuleId }, {
      vendorId: norm(device.vendorId || ""), productId: norm(device.productId || ""), serial: clip(device.serial || "", 128), class: clip(device.class || "", 32), name: device.name || "",
    });
    return { ...result, policyId: policy.id, policyName: policy.name, policySource: resolved.source, policyMatch: resolved.matched, ruleName: names.ruleName };
  }

  evidencePack(tenantId: string, from = "", to = "") {
    const tenant = this.requireTenant(tenantId);
    const policies = this.store.listPolicies(tenantId);
    const grants = this.store.listGrants(tenantId);
    const reviews = this.campaigns(tenantId);
    const range = from || to ? { from, to } : {};
    const last = this.store.lastEvent(tenantId);
    return buildEvidencePack({
      product: "USB Control", tenant: tenant.name, generatedAt: nowIso(), from, to, events: [], policies, grants, reviews,
      chain: verifyTenantChain(this.store, tenantId),
      head: last?.hash || GENESIS,
      typeCounts: this.store.eventTypeCounts(tenantId, range),
      decisionCounts: this.store.eventDecisionCounts(tenantId, range),
    });
  }

  investigations(tenantId: string, query: { user?: string; device?: string; endpoint?: string; from?: string; to?: string; types?: string[]; q?: string; cursor?: string; limit?: number; includeHidden?: boolean }) {
    this.requireTenant(tenantId);
    this.maintainFleet(tenantId);
    try {
      const hideFleet = query.includeHidden === false && !query.endpoint;
      const excludeEndpointIds = hideFleet
        ? this.store.listEndpoints(tenantId).filter((row) => row.revokedAt || row.archivedAt).map((row) => row.id)
        : undefined;
      const page = this.store.investigateEvents(tenantId, { ...query, excludeEndpointIds });
      const policies = this.store.listPolicies(tenantId);
      return { ...page, events: page.events.map((event) => {
        const names = resolveNames(event, policies);
        return publicEvent({ ...event, policyId: names.policyId, policyName: names.policyName, ruleName: names.ruleName });
      }), csv: investigationCsv(page.events) };
    } catch (error) {
      if (error instanceof DateRangeError) throw new ServiceError(400, error.message);
      throw error;
    }
  }

  executive(tenantId: string, range = "30d", now = Date.now()) {
    this.requireTenant(tenantId);
    this.maintainFleet(tenantId);
    const live = liveEndpoints(this.store.listEndpoints(tenantId));
    const names = new Map(live.map((row) => [row.id, row.hostname]));
    const policies = this.store.listPolicies(tenantId);
    const fleet = this.fleetView(tenantId);
    const liveIds = new Set(live.map((row) => row.id));
    const rolled = this.executiveFromRollups(tenantId, range, now, names, liveIds);
    return { ...executiveSummary({
      now,
      range,
      exceptions: policies.flatMap((policy) => policy.document.exceptions || []),
      grants: this.store.listGrants(tenantId).filter((grant) => !grant.endpointId || liveIds.has(grant.endpointId)),
      events: rolled.events,
      reviews: this.campaigns(tenantId),
      endpointNames: names,
      blockedByDay: rolled.blockedByDay,
      topUsers: rolled.topUsers,
      topEndpoints: rolled.topEndpoints,
    }), fleet };
  }

  siemStatus(tenantId: string) {
    this.requireTenant(tenantId);
    const jobs = this.store.listRecords(tenantId, "siem").map((row) => ({ id: row.id, ...(row.json as { attempt?: number; state?: string; nextAt?: string; event?: { type?: string; eventTime?: string } }) }));
    const count = (state: string) => jobs.filter((job) => job.state === state).length;
    const last = jobs.filter((job) => job.state === "sent").map((job) => job.nextAt || "").sort().at(-1) || "";
    return {
      pending: count("retry"),
      retrying: jobs.filter((job) => job.state === "retry" && (job.attempt || 0) > 0).length,
      dead: count("dead"),
      sent: count("sent"),
      lastSuccess: last,
      deadLetters: jobs.filter((job) => job.state === "dead").slice(0, 50).map((job) => ({ id: job.id, attempt: job.attempt || 0, type: job.event?.type || "", at: job.event?.eventTime || "" })),
      destinations: this.listDestinations(tenantId),
    };
  }

  listDestinations(tenantId: string): PublicSiemDestination[] {
    this.requireTenant(tenantId);
    return this.store.listRecords(tenantId, "siem-destination").map((row) => publicDestination(row.json as SiemDestination));
  }

  saveDestination(tenantId: string, input: Record<string, unknown>, actor: Actor): PublicSiemDestination {
    this.assertNotAuditor(actor);
    this.requireTenant(tenantId);
    const id = String(input.id || "") || newId("dest");
    const existing = this.store.listRecords(tenantId, "siem-destination").find((row) => row.id === id)?.json as SiemDestination | undefined;
    const kind = destinationKind(String(input.kind || existing?.kind || "webhook"));
    const name = clip(String(input.name || existing?.name || "SIEM destination"), 80) || "SIEM destination";
    const url = String(input.url || existing?.url || "").trim();
    const host = String(input.host || existing?.host || "").trim();
    const port = Math.max(1, Math.min(65535, Number(input.port || existing?.port || 6514) || 6514));
    const incomingToken = String(input.token || "");
    const token = !incomingToken || incomingToken === "••••••••" ? (existing?.token || "") : incomingToken;
    if (kind === "syslog") {
      this.assertSafeSyslogHost(host);
    } else {
      try {
        validateSignatureUrl(url);
      } catch (error) {
        throw new ServiceError(400, error instanceof Error ? error.message : "Enter a valid HTTPS destination URL.");
      }
    }
    if (kind === "sentinel" && (!String(input.sentinelRuleId || existing?.sentinelRuleId || "").trim() || !String(input.sentinelStream || existing?.sentinelStream || "").trim())) {
      throw new ServiceError(400, "Sentinel needs a data collection rule ID and a stream name.");
    }
    const row: SiemDestination = {
      id, tenantId, name, kind, enabled: input.enabled === undefined ? existing?.enabled !== false : input.enabled === true || input.enabled === "true" || input.enabled === "1",
      url, token, host, port,
      sentinelRuleId: String(input.sentinelRuleId || existing?.sentinelRuleId || ""),
      sentinelStream: String(input.sentinelStream || existing?.sentinelStream || "Custom-USBControl_CL"),
      useManagedIdentity: input.useManagedIdentity === true || input.useManagedIdentity === "true" || existing?.useManagedIdentity === true,
      format: siemFormat(input.format || existing?.format),
      lastError: existing?.lastError || "", lastSuccessAt: existing?.lastSuccessAt || "", updatedAt: nowIso(),
    };
    this.store.putRecord({ id, tenantId, kind: "siem-destination", json: row });
    this.audit(tenantId, "", "siem.destination_saved", "allow", actor.label, `Saved SIEM destination ${name}`, {}, deviceBlank());
    return publicDestination(row);
  }

  deleteDestination(tenantId: string, id: string, actor: Actor) {
    this.assertNotAuditor(actor);
    this.requireTenant(tenantId);
    const existing = this.store.listRecords(tenantId, "siem-destination").find((row) => row.id === id);
    if (!existing) throw new ServiceError(404, "That destination was not found.");
    this.store.deleteRecord(id);
    this.audit(tenantId, "", "siem.destination_deleted", "allow", actor.label, "Deleted a SIEM destination", {}, deviceBlank());
    return { id };
  }

  private enabledDestinations(tenantId: string): SiemDestination[] {
    return this.store.listRecords(tenantId, "siem-destination").map((row) => row.json as SiemDestination).filter((row) => row.enabled);
  }

  private destinationTransport(_destination: SiemDestination, transport: SiemTransport): SiemTransport {
    return transport;
  }

  private rememberDestinationResult(destination: SiemDestination, ok: boolean) {
    const next = { ...destination, lastError: ok ? "" : "Delivery failed", lastSuccessAt: ok ? nowIso() : destination.lastSuccessAt, updatedAt: nowIso() };
    this.store.putRecord({ id: destination.id, tenantId: destination.tenantId, kind: "siem-destination", json: next });
  }

  private assertSafeSyslogHost(host: string) {
    const value = host.trim().toLowerCase();
    if (!value || value === "localhost" || value.endsWith(".localhost") || value === "metadata.google.internal") {
      throw new ServiceError(400, "That syslog host is not allowed.");
    }
    try {
      validateSignatureUrl(`https://${value.includes(":") ? `[${value}]` : value}/`);
    } catch (error) {
      throw new ServiceError(400, error instanceof Error ? error.message : "That syslog host is not allowed.");
    }
  }

  retrySiem(tenantId: string, actor: Actor) {
    this.requireTenant(tenantId);
    let replayed = 0;
    for (const row of this.store.listRecords(tenantId, "siem")) {
      const job = row.json as { state?: string; event?: unknown };
      if (job.state !== "dead") continue;
      this.store.putRecord({ id: row.id, tenantId, kind: "siem", json: { ...job, state: "retry", attempt: 0, nextAt: nowIso() } });
      replayed += 1;
    }
    this.audit(tenantId, "", "siem.retry", "allow", actor.label, `Replayed ${replayed} dead letters`, {}, deviceBlank());
    return { replayed };
  }

  async testSiem(tenantId: string, actor: Actor, transport?: SiemTransport) {
    this.audit(tenantId, "", "siem.test", "audit", actor.label, "SIEM test event", {}, deviceBlank());
    const destinations = this.enabledDestinations(tenantId);
    if (!siemEnabled() && destinations.length === 0) {
      throw new ServiceError(400, "Configure and enable a destination before sending a test event.");
    }
    const flushed = await this.flushSiem({ transport });
    const failed = this.listDestinations(tenantId).filter((row) => row.enabled && row.lastError);
    return { queued: true, ...flushed, destinations: this.listDestinations(tenantId), error: failed[0]?.lastError || "" };
  }

  approvalsMine(tenantId: string, actor: Actor) {
    this.requireTenant(tenantId);
    const names = new Map(this.store.listEndpoints(tenantId).map((row) => [row.id, row.hostname]));
    return this.store.listGrants(tenantId).filter((grant) => this.canSeeApproval(actor, grant)).map((grant) => ({ ...publicGrant(grant), hostname: names.get(grant.endpointId) || "" }));
  }

  private canSeeApproval(actor: Actor, grant: Grant): boolean {
    if (this.isManager(actor, grant)) return true;
    if (!this.isSecurityApprover(actor)) return false;
    return this.isSecurityRouted(grant);
  }

  private isSecurityApprover(actor: Actor): boolean {
    return actor.role === "admin" || actor.role === "approver";
  }

  private isSecurityRouted(grant: Grant): boolean {
    const route = grant.approvalRoute || "security";
    if (route === "security") return true;
    return !grant.managerUpn && !grant.managerObjectId;
  }

  myAccess(tenantId: string, actor: Actor) {
    this.requireTenant(tenantId);
    const names = new Map(this.store.listEndpoints(tenantId).map((row) => [row.id, row.hostname]));
    return this.store.listGrants(tenantId).filter((grant) => this.samePerson(actor, grant)).map((grant) => ({ ...publicGrant(grant), hostname: names.get(grant.endpointId) || "" }));
  }

  async approvalCallback(token: string, action: "approve" | "deny", comment = "", actor: Actor) {
    this.assertNotAuditor(actor);
    const hash = sha256(token || "");
    const pending = this.findPendingApproval(hash);
    if (!pending) throw new ServiceError(403, "That approval link has already been used.");
    if ((pending.approvalRoute || "security") !== "manager") {
      this.store.consumeApprovalToken(hash);
      throw new ServiceError(403, "That approval link cannot approve this request.");
    }
    if (!this.isManager(actor, pending) && !this.samePerson(actor, pending)) {
      throw new ServiceError(403, "Only this person's manager can approve this request.");
    }
    const found = this.store.consumeApprovalToken(hash);
    if (!found) throw new ServiceError(403, "That approval link has already been used.");
    if ((found.approvalRoute || "security") !== "manager") {
      throw new ServiceError(403, "That approval link cannot approve this request.");
    }
    found.decisionComment = clip(comment, 300);
    this.rejectSelfApproval(found.tenantId, found, actor);
    if (!this.isManager(actor, found)) throw new ServiceError(403, "Only this person's manager can approve this request.");
    if (found.approvalPolicy === "manager-then-security") {
      found.approvalRoute = "security";
      found.approvalTokenHash = "";
      this.store.updateGrant(found);
      this.audit(found.tenantId, found.endpointId, "jit.approved", "allow", actor.label, "Manager approved. Waiting for a security approver.", { grantId: found.id }, grantDevice(found));
      return publicGrant(found);
    }
    if (action === "deny") {
      found.status = "denied";
      found.decidedAt = nowIso();
      found.approver = actor.label;
      found.approvalTokenHash = "";
      this.store.updateGrant(found);
      this.audit(found.tenantId, found.endpointId, "jit.denied", "block", actor.label, found.reason, { grantId: found.id }, grantDevice(found));
      return publicGrant(found);
    }
    await this.activate(found, found.minutes, actor.label);
    return publicGrant(this.store.getGrant(found.id) || found);
  }

  private findPendingApproval(hash: string): Grant | undefined {
    if (!hash) return undefined;
    for (const tenant of this.store.listTenants()) {
      const found = this.store.listGrants(tenant.id).find((grant) => grant.status === "pending" && sameHash(grant.approvalTokenHash, hash));
      if (found) return found;
    }
    return undefined;
  }

  async maintain(now = Date.now()) {
    const syncMinutes = Math.max(1, Number(process.env.USBC_SYNC_MINUTES || 15) || 15);
    for (const tenant of this.store.listTenants()) {
      this.expireGrants(tenant.id);
      this.expireExceptions(tenant.id);
      this.reviewState(tenant.id);
      this.noteUnconfiguredSyncCorrection(tenant.id);
      const snapshot = this.store.getDirectory(tenant.id);
      const stale = !snapshot || now - Date.parse(snapshot.syncedAt || "") >= syncMinutes * 60_000;
      if (stale && directoryConfigured(tenant) && directoryMode("production", tenant.entraTenantId, tenant.adBaseDn || "", this.adBind(tenant.id)) === "live") {
        try {
          await this.sync(tenant.id, "production", { label: "system", kind: "key", memberId: "", stage: "production" });
        } catch {
          // A directory outage leaves the last snapshot in place. Risk stays at the last known value.
        }
      }
      this.revokeRisky(tenant.id);
      await this.flushNotifications(tenant.id);
      const signatures = this.signatureSettings(tenant.id);
      const age = signatures.lastSyncAt ? now - Date.parse(signatures.lastSyncAt) : Number.POSITIVE_INFINITY;
      if (signatures.autoSync && age >= 6 * 3600_000) {
        try {
          await this.syncSignaturesOnline(tenant.id, { engine: "clamav" }, { label: "system", kind: "key", memberId: "", stage: "production", role: "admin" });
        } catch {
          // Keep the last good bundle if the official mirror is unreachable.
        }
      }
    }
    return this.flushSiem({ now });
  }

  revokeRisky(tenantId: string) {
    const directory = this.store.getDirectory(tenantId);
    const users = directory?.users || [];
    for (const grant of this.store.listGrants(tenantId)) {
      if (grant.status !== "approved") continue;
      const policy = completePolicy(this.policyForEndpoint(grant.endpointId)?.document);
      if (!policy.risk.enabled) continue;
      const person = users.find((user) => user.upn.toLowerCase() === (grant.subjectUpn || "").toLowerCase() || (grant.subjectSid && user.sid.toLowerCase() === grant.subjectSid.toLowerCase()));
      const endpoint = this.store.getEndpoint(grant.endpointId);
      const level = (person?.riskLevel || "unknown").toLowerCase();
      const threshold = policy.risk.blockUserRiskAt === "medium" ? 2 : 3;
      const rank = level === "low" ? 1 : level === "medium" ? 2 : level === "high" ? 3 : 0;
      const risky = level === "unknown" ? policy.risk.unknownRisk === "block" : rank >= threshold;
      const device = policy.risk.blockNoncompliantDevice && endpoint?.intune === "noncompliant";
      if (!risky && !device) continue;
      grant.status = "expired";
      grant.expiresAt = nowIso();
      grant.expiryAudited = true;
      grant.code = "";
      this.store.updateGrant(grant);
      this.audit(tenantId, grant.endpointId, "jit.revoked.risk", "block", "system", risky ? "User risk revoked temporary access" : "The computer is noncompliant", { grantId: grant.id }, grantDevice(grant));
    }
  }

  private routeGrant(tenantId: string, grant: Grant, document: PolicyDocument | undefined) {
    const approval = document?.jit.approval || "security";
    grant.approvalPolicy = approval;
    const directory = this.store.getDirectory(tenantId);
    const person = resolveIdentity(directory, { upn: grant.subjectUpn, sid: grant.subjectSid });
    const managerUpn = person?.managerUpn || "";
    const managerId = person?.managerObjectId || "";
    if ((approval === "manager" || approval === "manager-then-security") && (managerUpn || managerId)) {
      grant.approvalRoute = "manager";
      grant.managerUpn = managerUpn;
      grant.managerObjectId = managerId;
      grant.routeNote = `Routed to ${managerUpn || managerId}`;
    } else {
      grant.approvalRoute = "security";
      grant.routeNote = approval === "security" ? "Routed to security approvers" : "No manager is listed for this person. Security approvers will decide.";
    }
    grant.approvalTokenHash = "";
    if (grant.approvalRoute === "manager") {
      const token = newToken("usbc_appr");
      grant.approvalTokenHash = sha256(token);
      (grant as Grant & { approvalToken?: string }).approvalToken = token;
    }
  }

  private queueApprovalNotice(grant: Grant, hostname: string) {
    const token = (grant as Grant & { approvalToken?: string }).approvalToken || "";
    delete (grant as Grant & { approvalToken?: string }).approvalToken;
    if (!token) return;
    const origin = (process.env.USBC_PUBLIC_ORIGIN || "").replace(/\/$/, "");
    const notice = {
      grantId: grant.id,
      tenantId: grant.tenantId,
      requester: grant.subjectUpn || grant.requestedBy || "requester",
      managerUpn: grant.managerUpn || "",
      reason: grant.reason,
      minutes: grant.minutes,
      device: grant.deviceName,
      computer: hostname,
      token,
      callbackUrl: origin ? `${origin}/api/v1/approvals/callback` : "/api/v1/approvals/callback",
    };
    this.store.putRecord({
      id: newId("ntf"),
      tenantId: grant.tenantId,
      kind: "approval-notify",
      json: { attempt: 0, state: "retry", nextAt: nowIso(), notice, teams: teamsCard(notice), slack: slackBlocks(notice) },
    });
  }

  private async flushNotifications(tenantId: string) {
    const url = process.env.USBC_APPROVAL_WEBHOOK_URL || "";
    if (!url) return;
    try {
      const { assertPublicWebhookUrl } = await import("./webhook-guard.js");
      await assertPublicWebhookUrl(url);
    } catch {
      return;
    }
    for (const row of this.store.listRecords(tenantId, "approval-notify")) {
      const job = row.json as { state?: string; attempt?: number; nextAt?: string; teams?: unknown; slack?: unknown };
      if (!job || job.state === "sent" || job.state === "dead") continue;
      if (Date.parse(job.nextAt || "") > Date.now()) continue;
      let ok = false;
      try {
        const response = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ teams: job.teams, slack: job.slack }), redirect: "error", signal: AbortSignal.timeout(5000) });
        ok = response.ok;
      } catch {
        ok = false;
      }
      const attempt = (job.attempt || 0) + 1;
      const state = ok ? "sent" : attempt >= 5 ? "dead" : "retry";
      this.store.putRecord({ id: row.id, tenantId, kind: "approval-notify", json: { ...job, attempt, state, nextAt: new Date(Date.now() + attempt * 30_000).toISOString() } });
    }
  }

  private rejectSelfApproval(tenantId: string, grant: Grant, actor: Actor) {
    if (!this.samePerson(actor, grant)) return;
    this.audit(tenantId, grant.endpointId || "", "jit.self_approval", "block", actor.label, "Self-approval was refused", { grantId: grant.id || "" }, grant.id ? grantDevice(grant) : deviceBlank());
    throw new ServiceError(403, "You cannot approve your own request.");
  }

  private isManager(actor: Actor, grant: Grant): boolean {
    const ids = actorIds(actor);
    const manager = [grant.managerUpn, grant.managerObjectId].map((value) => (value || "").trim().toLowerCase()).filter(Boolean);
    return manager.some((value) => ids.has(value));
  }

  private samePerson(actor: Actor, grant: Grant): boolean {
    const ids = actorIds(actor);
    const subject = [grant.subjectUpn, grant.subjectSid, grant.requestedBy].map((value) => (value || "").trim().toLowerCase()).filter(Boolean);
    return subject.some((value) => ids.has(value));
  }

  scanView(tenantId: string) {
    this.requireTenant(tenantId);
    const names = new Map(this.store.listEndpoints(tenantId).map((row) => [row.id, row.hostname]));
    const policies = this.activePolicies(tenantId).map((policy) => ({ id: policy.id, name: policy.name, document: completePolicy(policy.document) }));
    const board = scanBoard(this.store.queryEvents(tenantId, { types: SCAN_TYPES }), names);
    const exceptions = this.store.listPolicies(tenantId).flatMap((policy) => completePolicy(policy.document).scanExceptions.map((item) => ({ ...item, policyId: policy.id, policyName: policy.name, status: item.expiresAt && Date.parse(item.expiresAt) < Date.now() ? "expired" : "active" })));
    return {
      ...board,
      exceptions,
      policies: policies.map((policy) => ({ id: policy.id, name: policy.name, forceBeforeMount: policy.document.scan.forceBeforeMount })),
      signatures: this.signatureView(tenantId),
    };
  }

  signatureView(tenantId: string) {
    this.requireTenant(tenantId);
    return { ...signatureBoard(listSignatureRecords(this.store, tenantId), this.store.listEndpoints(tenantId)), settings: this.signatureSettings(tenantId) };
  }

  signatureSettings(tenantId: string) {
    const row = this.store.listRecords(tenantId, "av-signature-settings")[0];
    const json = (row?.json || {}) as { autoSync?: boolean; lastSyncAt?: string };
    return { autoSync: json.autoSync === true, lastSyncAt: json.lastSyncAt || "" };
  }

  saveSignatureSettings(tenantId: string, input: { autoSync?: boolean }, actor: Actor) {
    this.assertNotAuditor(actor);
    this.requireTenant(tenantId);
    const current = this.signatureSettings(tenantId);
    const next = { autoSync: input.autoSync === true, lastSyncAt: current.lastSyncAt };
    this.store.putRecord({ id: `avsync_${tenantId}`, tenantId, kind: "av-signature-settings", json: next });
    this.audit(tenantId, "", "av.signature.settings", "allow", actor.label, next.autoSync ? "Enabled automatic online signature sync" : "Disabled automatic online signature sync", {}, deviceBlank());
    return next;
  }

  async syncSignaturesOnline(tenantId: string, input: { engine?: string }, actor: Actor, transport?: SignatureTransport) {
    this.assertNotAuditor(actor);
    const engine = engineOf(input.engine);
    const url = officialSignatureUrl(engine);
    if (!url) throw new ServiceError(400, "YARA has no official online feed. Use the offline upload or an internal mirror.");
    const saved = await this.fetchSignature(tenantId, { url, engine, version: engine === "clamav" ? "daily" : "", source: "online" }, actor, transport);
    const settings = this.signatureSettings(tenantId);
    this.store.putRecord({ id: `avsync_${tenantId}`, tenantId, kind: "av-signature-settings", json: { autoSync: settings.autoSync, lastSyncAt: nowIso() } });
    return saved;
  }

  async fetchSignature(tenantId: string, input: { url?: string; sha256?: string; engine?: string; version?: string; source?: SignatureSource }, actor: Actor, transport?: SignatureTransport) {
    this.assertNotAuditor(actor);
    const tenant = this.requireTenant(tenantId);
    const engine = engineOf(input.engine);
    let url;
    try {
      url = validateSignatureUrl(String(input.url || ""), { allowHttp: allowInsecureSignatureHttp() });
    } catch (error) {
      this.rethrowSignature(error);
    }
    const bytes = isDemoOrganization(tenant)
      ? simulatedBundle(url.toString(), engine)
      : await this.downloadOrReject(url.toString(), transport, engine, input.source === "online");
    return this.commitSignature({
      tenantId, engine, source: input.source === "online" ? "online" : "url", bytes, fileName: fileNameFromUrl(url, engine),
      sha256: String(input.sha256 || ""), version: String(input.version || ""), actor, host: url.hostname,
    });
  }

  importSignature(tenantId: string, input: { filename?: string; bytes: Buffer; sha256?: string; engine?: string; version?: string }, actor: Actor) {
    this.assertNotAuditor(actor);
    this.requireTenant(tenantId);
    const engine = engineOf(input.engine);
    let fileName = "daily.cvd";
    try {
      fileName = safeFileName(String(input.filename || (engine === "yara" ? "rules.yar" : "daily.cvd")));
      if (!extensionAllowed(engine, fileName)) throw new SignatureError(400, "Upload a ClamAV .cvd, .cld, .zip, or .tar.gz bundle, or a YARA .yar bundle.");
    } catch (error) {
      this.rethrowSignature(error);
    }
    return this.commitSignature({
      tenantId, engine, source: "upload", bytes: input.bytes, fileName,
      sha256: String(input.sha256 || ""), version: String(input.version || ""), actor, host: "",
    });
  }

  activateSignature(tenantId: string, id: string, actor: Actor) {
    this.assertNotAuditor(actor);
    this.requireTenant(tenantId);
    const rows = listSignatureRecords(this.store, tenantId);
    const chosen = rows.find((row) => row.id === id);
    if (!chosen) throw new ServiceError(404, "That signature bundle was not found.");
    for (const row of rows) {
      if (row.engine !== chosen.engine) continue;
      const next = { ...row, active: row.id === chosen.id };
      this.rememberSignature(next);
    }
    this.audit(tenantId, "", "av.signature.activated", "allow", actor.label, `Activated ${chosen.engine} ${chosen.version} ${chosen.sha256}`, { ruleId: chosen.id }, deviceBlank());
    return this.signatureView(tenantId);
  }

  deleteSignature(tenantId: string, id: string, actor: Actor) {
    this.assertNotAuditor(actor);
    this.requireTenant(tenantId);
    const chosen = listSignatureRecords(this.store, tenantId).find((row) => row.id === id);
    if (!chosen) throw new ServiceError(404, "That signature bundle was not found.");
    this.store.deleteRecord(chosen.id);
    removeBundleFile(chosen.tenantId, chosen.id);
    this.audit(tenantId, "", "av.signature.deleted", "block", actor.label, `Removed ${chosen.engine} ${chosen.version} ${chosen.sha256}`, { ruleId: chosen.id }, deviceBlank());
    return this.signatureView(tenantId);
  }

  agentSignature(endpoint: Endpoint, id = "") {
    const rows = listSignatureRecords(this.store, endpoint.tenantId).filter((row) => row.tenantId === endpoint.tenantId);
    const wanted = id === "active" ? "" : id;
    const chosen = wanted
      ? rows.find((row) => row.id === wanted)
      : rows.find((row) => row.active && row.engine === "clamav") || rows.find((row) => row.active);
    if (!chosen) throw new ServiceError(404, "No signature bundle is active for this computer.");
    let bytes: Buffer;
    try {
      bytes = readBundleFile(chosen.tenantId, chosen.id);
    } catch {
      throw new ServiceError(404, "That signature bundle is not on this server.");
    }
    if (sha256Buffer(bytes) !== chosen.sha256) throw new ServiceError(409, "The stored signature bundle failed its checksum.");
    return { record: chosen, bytes };
  }

  addScanException(tenantId: string, policyId: string, input: Partial<ScanException>, actor: Actor) {
    this.assertNotAuditor(actor);
    const policy = this.ownedPolicy(tenantId, policyId);
    const document = completePolicy(policy.document);
    const row: ScanException = {
      id: newId("sx"),
      kind: input.kind || "serial",
      serial: clip(input.serial || "", 64),
      sha256: clip(input.sha256 || "", 64).toLowerCase(),
      pathPattern: clip(input.pathPattern || "", 180),
      upn: clip(input.upn || "", 180),
      groupId: clip(input.groupId || "", 80),
      owner: clip(input.owner || actor.label, 80),
      reason: clip(input.reason || "", 200),
      expiresAt: input.expiresAt || "",
      createdAt: nowIso(),
    };
    const problem = scanExceptionError(row);
    if (problem) throw new ServiceError(400, problem);
    document.scanExceptions.push(row);
    const invalid = validateDocument(document);
    if (invalid) throw new ServiceError(400, invalid);
    policy.document = document;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `Scan exception ${row.kind}`);
    this.audit(tenantId, "", "scan.exception.created", "allow", actor.label, `Scan exception ${row.kind} for ${row.owner}: ${row.reason}`, { ruleId: row.id }, { vendorId: "", productId: "", serial: row.serial, class: "storage", name: row.kind });
    return row;
  }

  removeScanException(tenantId: string, policyId: string, exceptionId: string, actor: Actor) {
    this.assertNotAuditor(actor);
    const policy = this.ownedPolicy(tenantId, policyId);
    const document = completePolicy(policy.document);
    const removed = document.scanExceptions.find((item) => item.id === exceptionId);
    if (!removed) throw new ServiceError(404, "That scan exception was not found.");
    document.scanExceptions = document.scanExceptions.filter((item) => item.id !== exceptionId);
    policy.document = document;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `Removed scan exception ${removed.kind}`);
    this.audit(tenantId, "", "scan.exception.removed", "block", actor.label, `Removed scan exception ${removed.kind}: ${removed.reason}`, { ruleId: removed.id }, { vendorId: "", productId: "", serial: removed.serial, class: "storage", name: removed.kind });
    return policy;
  }

  insightView(tenantId: string, days: number) {
    this.requireTenant(tenantId);
    const names = new Map(this.store.listEndpoints(tenantId).map((row) => [row.id, row.hostname]));
    const endpoints = new Map(this.store.listEndpoints(tenantId).map((row) => [row.id, row.consoleUser || ""]));
    const states: Record<string, string> = {};
    for (const row of this.store.listRecords(tenantId, "anomaly-state")) {
      const json = row.json as { status?: string };
      if (json.status) states[row.id] = json.status;
    }
    return insights({
      policies: this.store.listPolicies(tenantId),
      directory: this.store.getDirectory(tenantId),
      usage: this.store.listRecords(tenantId, "usage").map((row) => row.json as UsageRow),
      events: this.insightEvents(tenantId, days),
      devices: this.store.listDevices(tenantId).map((device) => ({ ...device, consoleUser: endpoints.get(device.endpointId) || "" })),
      names,
      windowDays: days,
      states,
      tenantId,
    });
  }

  revokeUnused(tenantId: string, input: { policyId: string; kind: string; name: string; exceptionId?: string }, actor: Actor) {
    this.assertNotAuditor(actor);
    if (input.exceptionId) return this.removeException(tenantId, input.policyId, input.exceptionId, actor);
    if (input.kind === "user" && input.name.includes("@")) {
      return this.addException(tenantId, input.policyId, { kind: "user", access: "deny", upn: input.name, reason: "Unused USB permission revoked", owner: actor.label }, actor);
    }
    const policy = this.ownedPolicy(tenantId, input.policyId);
    const document = completePolicy(policy.document);
    const directory = this.store.getDirectory(tenantId);
    const group = (directory?.groups || []).find((item) => item.name === input.name || item.id === input.name);
    document.storage.groups = document.storage.groups.filter((item) => item.groupId !== group?.id && item.groupId !== input.name);
    policy.document = document;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `Revoked unused USB permission for ${input.name}`);
    this.audit(tenantId, "", "policy.updated", "block", actor.label, `Revoked unused USB permission for ${input.name}`, {}, deviceBlank());
    return policy;
  }

  reviewUnused(tenantId: string, actor: Actor, name: string) {
    this.assertNotAuditor(actor);
    return this.startReview(tenantId, actor, { name: clip(name || "Unused USB access review", 80), days: 30, autoRevoke: false });
  }

  setAnomalyStatus(tenantId: string, id: string, status: string, actor: Actor) {
    this.assertNotAuditor(actor);
    this.requireTenant(tenantId);
    const next = status === "investigating" || status === "acknowledged" ? status : "open";
    try {
      this.store.putRecord({ id: clip(id, 40), tenantId, kind: "anomaly-state", json: { status: next, actor: actor.label, at: nowIso() } });
    } catch (error) {
      if (error instanceof RecordConflict) throw new ServiceError(error.status, error.message);
      throw error;
    }
    this.audit(tenantId, "", "anomaly.updated", "allow", actor.label, `Anomaly ${clip(id, 40)} marked ${next}`, { ruleId: clip(id, 40) }, deviceBlank());
    return { id, status: next };
  }

  dlpView(tenantId: string) {
    this.requireTenant(tenantId);
    const names = new Map(this.store.listEndpoints(tenantId).map((row) => [row.id, row.hostname]));
    const policies = this.activePolicies(tenantId).map((policy) => ({ id: policy.id, name: policy.name, dlp: completePolicy(policy.document).dlp }));
    const events = dlpEvents(this.store.queryEvents(tenantId, { types: DLP_TYPES }), names);
    return { policies, events, csv: dlpCsv(events), purview: this.purviewLabels(tenantId) };
  }

  purviewLabels(tenantId: string): PurviewSnapshot & { consentPath: string; permission: string } {
    const tenant = this.requireTenant(tenantId);
    const stored = this.readPurview(tenantId);
    if (stored) return { ...stored, consentPath: "/api/v1/directory/entra/consent", permission: PURVIEW_GRAPH_PERMISSION };
    const sampleTenant = tenant.id === "ten_lab" || tenant.id === "ten_northwind" || isSampleDirectory(tenant.entraTenantId) || !tenant.entraTenantId;
    if (!sampleTenant && purviewMode("production", tenant.entraTenantId) === "unconfigured") {
      return { ...unconfiguredPurviewSnapshot(), consentPath: "/api/v1/directory/entra/consent" };
    }
    if (sampleTenant) {
      const syncedAt = "";
      return {
        source: "sample",
        syncedAt,
        warning: "",
        permission: PURVIEW_GRAPH_PERMISSION,
        labels: samplePurviewLabels(syncedAt || nowIso()),
        consentPath: "/api/v1/directory/entra/consent",
      };
    }
    return {
      source: "live",
      syncedAt: "",
      warning: "Purview labels have not been synced yet.",
      permission: PURVIEW_GRAPH_PERMISSION,
      labels: [],
      consentPath: "/api/v1/directory/entra/consent",
    };
  }

  async syncPurview(tenantId: string, stage: "preview" | "production", actor: Actor) {
    this.assertAdmin(actor);
    const tenant = this.requireTenant(tenantId);
    const previous = this.readPurview(tenantId);
    const custom = (previous?.labels || []).filter((label) => label.source === "custom");
    const mode = purviewMode(stage, tenant.entraTenantId);
    let snapshot: PurviewSnapshot;
    if (mode === "unconfigured") {
      const kept = previous?.labels?.length ? previous.labels : custom;
      snapshot = { ...unconfiguredPurviewSnapshot(), labels: kept };
    } else if (mode === "sample") {
      const syncedAt = nowIso();
      snapshot = { source: "sample", syncedAt, warning: "", permission: PURVIEW_GRAPH_PERMISSION, labels: mergePurviewLabels(samplePurviewLabels(syncedAt), custom) };
    } else {
      try {
        const reading = await fetchPurviewLabels(tenant.entraTenantId);
        const syncedAt = nowIso();
        snapshot = {
          source: "live",
          syncedAt: reading.warning && reading.labels.length === 0 ? previous?.syncedAt || "" : syncedAt,
          warning: reading.warning,
          permission: PURVIEW_GRAPH_PERMISSION,
          labels: mergePurviewLabels(reading.labels.length ? reading.labels : (previous?.labels || []).filter((label) => label.source !== "custom"), custom),
        };
      } catch (error) {
        const message = error instanceof Error ? error.message : "Microsoft Graph could not be reached.";
        snapshot = {
          source: "live",
          syncedAt: previous?.syncedAt || "",
          warning: message.replace(/Bearer\s+\S+/gi, "Bearer ***"),
          permission: PURVIEW_GRAPH_PERMISSION,
          labels: previous?.labels || custom,
        };
      }
    }
    this.writePurview(tenantId, snapshot);
    this.audit(tenantId, "", "purview.labels.synced", snapshot.warning ? "audit" : "allow", actor.label, snapshot.warning || `Synced ${snapshot.labels.length} Purview sensitivity labels`, {}, deviceBlank());
    return { ...snapshot, consentPath: "/api/v1/directory/entra/consent" };
  }

  addCustomPurviewLabel(tenantId: string, input: { id?: string; name?: string; description?: string; parentId?: string; isActive?: boolean; color?: string; priority?: number }, actor: Actor) {
    this.assertAdmin(actor);
    this.requireTenant(tenantId);
    let label: PurviewLabel;
    try {
      label = normalizeCustomLabel(input);
    } catch (error) {
      throw new ServiceError(400, error instanceof Error ? error.message : "A custom Purview label is invalid.");
    }
    const current = this.purviewLabels(tenantId);
    const labels = mergePurviewLabels(current.labels.filter((item) => item.source !== "custom"), [...current.labels.filter((item) => item.source === "custom" && item.id !== label.id), label]);
    const snapshot: PurviewSnapshot = { source: current.source, syncedAt: current.syncedAt, warning: current.warning, permission: PURVIEW_GRAPH_PERMISSION, labels };
    this.writePurview(tenantId, snapshot);
    this.audit(tenantId, "", "purview.label.custom", "allow", actor.label, `Saved custom Purview label ${label.name}`, { ruleId: label.id }, deviceBlank());
    return label;
  }

  removeCustomPurviewLabel(tenantId: string, id: string, actor: Actor) {
    this.assertAdmin(actor);
    this.requireTenant(tenantId);
    const current = this.purviewLabels(tenantId);
    const wanted = id.trim().toLowerCase();
    const target = current.labels.find((label) => label.id === wanted);
    if (!target || target.source !== "custom") throw new ServiceError(404, "That custom Purview label was not found.");
    const snapshot: PurviewSnapshot = {
      source: current.source,
      syncedAt: current.syncedAt,
      warning: current.warning,
      permission: PURVIEW_GRAPH_PERMISSION,
      labels: current.labels.filter((label) => label.id !== wanted),
    };
    this.writePurview(tenantId, snapshot);
    this.audit(tenantId, "", "purview.label.custom.deleted", "allow", actor.label, `Removed custom Purview label ${target.name}`, { ruleId: target.id }, deviceBlank());
    return { ok: true };
  }

  private readPurview(tenantId: string): PurviewSnapshot | undefined {
    const row = this.store.listRecords(tenantId, "purview-labels")[0];
    return row ? row.json as PurviewSnapshot : undefined;
  }

  private writePurview(tenantId: string, snapshot: PurviewSnapshot) {
    try {
      this.store.putRecord({ id: `purview_${tenantId}`.slice(0, 80), tenantId, kind: "purview-labels", json: snapshot });
    } catch (error) {
      if (error instanceof RecordConflict) throw new ServiceError(error.status, error.message);
      throw error;
    }
  }

  saveDlp(tenantId: string, policyId: string, dlp: DlpSettings, actor: Actor) {
    this.assertNotAuditor(actor);
    const policy = this.ownedPolicy(tenantId, policyId);
    const document = completePolicy({ ...policy.document, dlp });
    const problem = validateDocument(document);
    if (problem) throw new ServiceError(400, problem);
    policy.document = document;
    policy.version += 1;
    policy.updatedAt = nowIso();
    this.writePolicy(policy, actor.label, `Updated DLP on ${policy.name}`);
    this.audit(tenantId, "", "dlp.policy.updated", document.dlp.enabled ? "block" : "audit", actor.label, `DLP ${document.dlp.enabled ? "enabled" : "disabled"} on ${policy.name} with ${document.dlp.rules.length} rules`, {}, deviceBlank());
    return policy;
  }

  onboardingEntra(tenantId: string) {
    const tenant = this.requireTenant(tenantId);
    const directory = this.store.getDirectory(tenantId);
    return entraChecklist({ demo: tenant.id === "ten_lab" || tenant.id === "ten_northwind" || directory?.source === "sample", configured: false, directory });
  }

  onboardingAd(tenantId: string, input: { url?: string; baseDn?: string; bindDn?: string }) {
    const tenant = this.requireTenant(tenantId);
    const directory = this.store.getDirectory(tenantId);
    const demo = tenant.id === "ten_lab" || tenant.id === "ten_northwind" || directory?.source === "sample";
    return adChecklist({ url: String(input.url || ""), baseDn: String(input.baseDn || tenant.adBaseDn || ""), bindDn: String(input.bindDn || ""), demo, directory });
  }

  onboardingUsers(tenantId: string, input: { source?: string; upn?: string; policyId?: string; approverGroupId?: string }) {
    this.requireTenant(tenantId);
    const policies = this.activePolicies(tenantId);
    const policy = policies.find((item) => item.id === input.policyId) || policies[0];
    const source = input.source === "ad" || input.source === "local" ? input.source : "entra";
    return userPreview({ source, upn: String(input.upn || ""), policy: policy?.document, directory: this.store.getDirectory(tenantId), approverGroupId: input.approverGroupId });
  }

  onboardDevice(tenantId: string, input: { policyId?: string; vendorId?: string; productId?: string; serial?: string; className?: string; owner?: string; encryption?: boolean; scanException?: boolean; reason?: string }, actor: Actor) {
    this.assertNotAuditor(actor);
    const preview = devicePreview({
      vendorId: String(input.vendorId || ""), productId: String(input.productId || ""), serial: String(input.serial || ""),
      className: String(input.className || "storage"), owner: String(input.owner || actor.label), encryption: Boolean(input.encryption), scanException: Boolean(input.scanException),
    });
    if (preview.error || !preview.rule) throw new ServiceError(400, preview.error || "That device could not be registered.");
    const policyId = String(input.policyId || this.baselinePolicy(tenantId).id);
    const added = this.addRule(tenantId, policyId, { ...preview.rule, action: "allow" }, actor);
    let scanExceptionId = "";
    if (preview.scanException) {
      const created = this.addScanException(tenantId, policyId, { kind: "serial", serial: preview.scanException.serial, owner: preview.scanException.owner, reason: clip(input.reason || preview.scanException.reason, 200) }, actor);
      scanExceptionId = created.id;
    }
    if (input.encryption) {
      const policy = this.ownedPolicy(tenantId, policyId);
      const document = completePolicy(policy.document);
      document.removable.requireEncryption = true;
      policy.document = document;
      this.writePolicy(policy, actor.label, "Required encryption for removable storage");
    }
    return { preview, policy: added.policy, scanExceptionId };
  }

  chainStatus(tenantId: string, full = false) {
    this.requireTenant(tenantId);
    return cachedChainStatus(this.store, tenantId, { full });
  }

  private reportFromRollups(tenantId: string, range: { from?: string; to?: string }, endpoints: { lastSeenAt: string; revokedAt?: string }[], names: Map<string, string>) {
    this.ensureRollups(tenantId);
    const fromDay = (range.from || "").slice(0, 10);
    const toDay = (range.to || "").slice(0, 10);
    const rollups = this.store.listRollups(tenantId, fromDay, toDay);
    if (rollups.length === 0) return undefined;
    const users = new Map<string, number>();
    const devices = new Map<string, number>();
    const computers = new Map<string, number>();
    const scans = { clean: 0, infected: 0, failed: 0, incomplete: 0, exempt: 0 };
    let jit = 0;
    let policyChanges = 0;
    let exceptions = 0;
    let reviews = 0;
    for (const row of rollups) {
      if (row.eventType === "scan.clean") scans.clean += row.count;
      if (row.eventType === "scan.infected") scans.infected += row.count;
      if (row.eventType === "scan.failed") scans.failed += row.count;
      if (row.eventType === "scan.incomplete") scans.incomplete += row.count;
      if (row.eventType === "exception.scan_exempt" || row.eventType === "scan.exempt") scans.exempt += row.count;
      if (row.eventType.startsWith("jit.")) jit += row.count;
      if (row.eventType === "policy.updated") policyChanges += row.count;
      if (row.eventType.startsWith("exception.")) exceptions += row.count;
      if (row.eventType.startsWith("access.review.")) reviews += row.count;
      const blocked = row.eventType === "device.blocked" || (row.decision === "block" && row.eventType.startsWith("device."));
      if (!blocked) continue;
      const hostname = names.get(row.endpointId) || "";
      const person = peopleLabel(row.actor, hostname);
      users.set(person, (users.get(person) || 0) + row.count);
      computers.set(hostname || row.endpointId || "unknown", (computers.get(hostname || row.endpointId || "unknown") || 0) + row.count);
      devices.set(row.endpointId || "unknown", (devices.get(row.endpointId || "unknown") || 0) + row.count);
    }
    const rank = (map: Map<string, number>) => [...map.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
    const enrolled = endpoints.filter((row) => !row.revokedAt);
    const now = Date.now();
    return {
      blockedByUser: rank(users),
      blockedByDevice: rank(devices),
      blockedByComputer: rank(computers),
      scans,
      jit,
      policyChanges,
      exceptions,
      reviews,
      coverage: {
        enrolled: enrolled.length,
        online: enrolled.filter((row) => Date.parse(row.lastSeenAt) >= now - 15 * 60_000).length,
        stale: enrolled.filter((row) => !Number.isFinite(Date.parse(row.lastSeenAt)) || Date.parse(row.lastSeenAt) < now - 24 * 3600_000).length,
      },
    };
  }

  private reportEvents(tenantId: string, query: { from?: string; to?: string }) {
    const range = { from: query.from, to: query.to };
    const rows = [
      ...this.store.queryEvents(tenantId, { ...range, blockedDevice: true }),
      ...this.store.queryEvents(tenantId, { ...range, typePrefixes: ["scan.", "jit.", "exception.", "access.review."] }),
      ...this.store.queryEvents(tenantId, { ...range, types: ["policy.updated", "scan.exempt"] }),
    ];
    const seen = new Set<number>();
    return rows.filter((event) => {
      if (seen.has(event.seq)) return false;
      seen.add(event.seq);
      return true;
    });
  }

  private executiveEvents(tenantId: string, range: string, now: number) {
    const days = range === "24h" ? 1 : range === "7d" ? 7 : range === "90d" ? 90 : 30;
    return this.store.queryEvents(tenantId, { blockedDevice: true, fromMs: now - days * 86400000, toMs: now });
  }

  private insightEvents(tenantId: string, days: number) {
    const window = days === 1 || days === 7 || days === 60 || days === 90 ? days : 30;
    const now = Date.now();
    return this.store.queryEvents(tenantId, { activityWindow: true, fromMs: now - window * 86400000, toMs: now + 60_000 });
  }

  private async downloadOrReject(url: string, transport?: SignatureTransport, engine: SignatureEngine = "clamav", online = false): Promise<Buffer> {
    try {
      return await downloadSignature(url, { allowHttp: allowInsecureSignatureHttp(), maxBytes: signatureMaxBytes(), transport });
    } catch (error) {
      if (!transport && online && engine === "clamav") {
        for (const fallback of CLAMAV_FALLBACK_URLS) {
          if (fallback === url) continue;
          try {
            return await downloadSignature(fallback, { allowHttp: allowInsecureSignatureHttp(), maxBytes: signatureMaxBytes() });
          } catch {
            // Try the next official ClamAV file name.
          }
        }
        const primary = error instanceof Error ? error.message : "The official ClamAV mirror did not return a bundle.";
        if (!freshclamBinary()) throw new ServiceError(502, primary);
        try {
          return await downloadWithFreshclam();
        } catch (freshError) {
          const secondary = freshError instanceof Error ? freshError.message : "";
          throw new ServiceError(502, secondary ? `${primary} ${secondary}` : primary);
        }
      }
      this.rethrowSignature(error);
    }
  }

  private commitSignature(input: { tenantId: string; engine: SignatureEngine; source: SignatureSource; bytes: Buffer; fileName: string; sha256: string; version: string; actor: Actor; host: string }) {
    if (input.bytes.length === 0) throw new ServiceError(400, "That signature bundle is empty.");
    if (input.bytes.length > signatureMaxBytes()) throw new ServiceError(413, "That signature bundle is too large.");
    let sum = "";
    try {
      sum = verifyChecksum(input.bytes, input.sha256);
    } catch (error) {
      this.rethrowSignature(error);
    }
    const version = clip(input.version || input.fileName.replace(/\.tar\.gz$|\.[a-z0-9]+$/i, ""), 80) || sum.slice(0, 12);
    const row: SignatureRecord = {
      id: newId("sig"), tenantId: input.tenantId, engine: input.engine, version, publishedAt: nowIso(), importedAt: nowIso(),
      importedBy: clip(input.actor.label, 80), source: input.source, sha256: sum, sizeBytes: input.bytes.length, active: true, fileName: input.fileName,
    };
    try {
      writeBundleFile(row.tenantId, row.id, input.bytes);
    } catch (error) {
      this.rethrowSignature(error);
    }
    for (const existing of listSignatureRecords(this.store, input.tenantId)) {
      if (existing.engine === row.engine && existing.active) this.rememberSignature({ ...existing, active: false });
    }
    this.rememberSignature(row);
    const where = input.host ? ` from ${input.host}` : "";
    const type = input.source === "url" ? "av.signature.fetched" : "av.signature.uploaded";
    this.audit(input.tenantId, "", type, "allow", input.actor.label, `${input.source === "url" ? "Fetched" : "Imported"} ${row.engine} ${row.version} ${row.sha256}${where}`, { ruleId: row.id }, deviceBlank());
    return row;
  }

  private rememberSignature(row: SignatureRecord) {
    try {
      this.store.putRecord({ id: row.id, tenantId: row.tenantId, kind: SIGNATURE_KIND, json: row });
    } catch (error) {
      if (error instanceof RecordConflict) throw new ServiceError(error.status, error.message);
      throw error;
    }
  }

  private rethrowSignature(error: unknown): never {
    if (error instanceof SignatureError) throw new ServiceError(error.status, error.message);
    if (error instanceof ServiceError) throw error;
    throw error;
  }

  oidcConfig(tenantId: string): OidcConfig {
    return { ...emptyOidc(), ...(this.store.listRecords(tenantId, "sso-oidc")[0]?.json as OidcConfig | undefined) };
  }

  samlConfig(tenantId: string): SamlConfig {
    return { ...emptySaml(), ...(this.store.listRecords(tenantId, "sso-saml")[0]?.json as SamlConfig | undefined) };
  }

  publicSso(tenantId: string, origin: string) {
    return {
      oidc: publicOidc(this.oidcConfig(tenantId), origin),
      saml: publicSaml(this.samlConfig(tenantId), origin),
      scim: {
        baseUrl: `${origin.replace(/\/$/, "")}/api/scim/v2`,
        tokens: this.store.listRecords(tenantId, "scim-token").map((row) => publicScimToken(row.json as ScimTokenRecord)),
      },
    };
  }

  saveOidc(tenantId: string, input: Record<string, unknown>, actor: Actor, origin: string) {
    this.assertAdminActor(actor);
    const current = this.oidcConfig(tenantId);
    const incoming = String(input.clientSecret || "");
    const next: OidcConfig = {
      enabled: input.enabled === true || input.enabled === "true" || input.enabled === "on",
      issuer: String(input.issuer || current.issuer).trim().slice(0, 300),
      clientId: String(input.clientId || current.clientId).trim().slice(0, 200),
      clientSecret: !incoming || incoming === "••••••••" ? current.clientSecret : incoming,
      groupClaim: String(input.groupClaim || current.groupClaim || "groups").trim().slice(0, 80),
      roleMaps: input.roleMaps !== undefined ? normalizeRoleMaps(input.roleMaps) : current.roleMaps,
      updatedAt: nowIso(),
    };
    this.store.putRecord({ id: `oidc_${tenantId}`, tenantId, kind: "sso-oidc", json: next });
    this.audit(tenantId, "", "sso.oidc_saved", "allow", actor.label, next.enabled ? "Enabled generic OIDC sign-in" : "Saved generic OIDC settings", {}, deviceBlank());
    return publicOidc(next, origin);
  }

  saveSaml(tenantId: string, input: Record<string, unknown>, actor: Actor, origin: string) {
    this.assertAdminActor(actor);
    const current = this.samlConfig(tenantId);
    const next: SamlConfig = {
      enabled: input.enabled === true || input.enabled === "true" || input.enabled === "on",
      metadataUrl: String(input.metadataUrl || current.metadataUrl).trim().slice(0, 400),
      metadataXml: String(input.metadataXml || current.metadataXml).slice(0, 200_000),
      certificate: String(input.certificate || current.certificate).slice(0, 20_000),
      emailAttribute: String(input.emailAttribute || current.emailAttribute || "email").slice(0, 80),
      groupAttribute: String(input.groupAttribute || current.groupAttribute || "groups").slice(0, 80),
      roleMaps: input.roleMaps !== undefined ? normalizeRoleMaps(input.roleMaps) : current.roleMaps,
      updatedAt: nowIso(),
    };
    this.store.putRecord({ id: `saml_${tenantId}`, tenantId, kind: "sso-saml", json: next });
    this.audit(tenantId, "", "sso.saml_saved", "allow", actor.label, next.enabled ? "Enabled SAML 2.0 sign-in" : "Saved SAML settings", {}, deviceBlank());
    return publicSaml(next, origin);
  }

  async testOidc(tenantId: string, actor: Actor) {
    this.assertAdminActor(actor);
    const config = this.oidcConfig(tenantId);
    if (!config.issuer) throw new ServiceError(400, "Save an issuer discovery URL first.");
    return discoverOidc(config.issuer);
  }

  rotateScimToken(tenantId: string, actor: Actor) {
    this.assertAdminActor(actor);
    for (const row of this.store.listRecords(tenantId, "scim-token")) {
      const token = row.json as ScimTokenRecord;
      if (!token.revokedAt) this.store.putRecord({ ...row, json: { ...token, revokedAt: nowIso() } });
    }
    const plain = mintScimToken();
    const record: ScimTokenRecord = { id: newId("scim"), hash: hashScimToken(plain), createdAt: nowIso(), lastUsedAt: "", revokedAt: "" };
    this.store.putRecord({ id: record.id, tenantId, kind: "scim-token", json: record });
    this.audit(tenantId, "", "scim.token_rotated", "allow", actor.label, "Rotated the SCIM bearer token", {}, deviceBlank());
    return { token: plain, record: publicScimToken(record) };
  }

  revokeScimToken(tenantId: string, id: string, actor: Actor) {
    this.assertAdminActor(actor);
    const row = this.store.listRecords(tenantId, "scim-token").find((item) => item.id === id);
    if (!row) throw new ServiceError(404, "That SCIM token was not found.");
    const token = row.json as ScimTokenRecord;
    this.store.putRecord({ ...row, json: { ...token, revokedAt: nowIso() } });
    return publicScimToken({ ...token, revokedAt: nowIso() });
  }

  scimTenant(authorization: string | null): { tenantId: string; token: ScimTokenRecord } {
    const plain = bearerToken(authorization);
    if (!plain) throw new ServiceError(401, "SCIM requests need a bearer token.");
    const hash = hashScimToken(plain);
    for (const tenant of this.store.listTenants()) {
      for (const row of this.store.listRecords(tenant.id, "scim-token")) {
        const token = row.json as ScimTokenRecord;
        if (!token.revokedAt && sameHash(token.hash, hash)) {
          this.store.putRecord({ ...row, json: { ...token, lastUsedAt: nowIso() } });
          return { tenantId: tenant.id, token };
        }
      }
    }
    throw new ServiceError(401, "That SCIM token is not valid.");
  }

  scimUsers(tenantId: string): ScimUser[] {
    return this.store.listRecords(tenantId, "scim-user").map((row) => row.json as ScimUser);
  }

  scimGroups(tenantId: string): ScimGroup[] {
    return this.store.listRecords(tenantId, "scim-group").map((row) => row.json as ScimGroup);
  }

  saveScimUser(tenantId: string, body: Record<string, unknown>, id = "") {
    const existing = id ? this.scimUsers(tenantId).find((row) => row.id === id) : undefined;
    if (id && !existing) throw new ServiceError(404, "That SCIM user was not found.");
    const user = userFromBody(body, existing);
    if (!user.userName) throw new ServiceError(400, "userName is required.");
    user.id = existing?.id || newId("usr");
    this.store.putRecord({ id: user.id, tenantId, kind: "scim-user", json: user });
    this.syncScimMembership(tenantId, user);
    return user;
  }

  patchScimUser(tenantId: string, id: string, body: Record<string, unknown>) {
    const existing = this.scimUsers(tenantId).find((row) => row.id === id);
    if (!existing) throw new ServiceError(404, "That SCIM user was not found.");
    return this.saveScimUser(tenantId, this.scimPatch(existing as unknown as Record<string, unknown>, body), id);
  }

  deleteScimUser(tenantId: string, id: string) {
    const existing = this.scimUsers(tenantId).find((row) => row.id === id);
    if (!existing) throw new ServiceError(404, "That SCIM user was not found.");
    existing.active = false;
    existing.meta.lastModified = nowIso();
    this.store.putRecord({ id, tenantId, kind: "scim-user", json: existing });
    this.syncScimMembership(tenantId, existing);
    return existing;
  }

  saveScimGroup(tenantId: string, body: Record<string, unknown>, id = "") {
    const existing = id ? this.scimGroups(tenantId).find((row) => row.id === id) : undefined;
    if (id && !existing) throw new ServiceError(404, "That SCIM group was not found.");
    const group = groupFromBody(body, existing);
    if (!group.displayName) throw new ServiceError(400, "displayName is required.");
    group.id = existing?.id || newId("grp");
    this.store.putRecord({ id: group.id, tenantId, kind: "scim-group", json: group });
    for (const user of this.scimUsers(tenantId)) this.syncScimMembership(tenantId, user);
    return group;
  }

  patchScimGroup(tenantId: string, id: string, body: Record<string, unknown>) {
    const existing = this.scimGroups(tenantId).find((row) => row.id === id);
    if (!existing) throw new ServiceError(404, "That SCIM group was not found.");
    return this.saveScimGroup(tenantId, this.scimPatch(existing as unknown as Record<string, unknown>, body), id);
  }

  deleteScimGroup(tenantId: string, id: string) {
    const existing = this.scimGroups(tenantId).find((row) => row.id === id);
    if (!existing) throw new ServiceError(404, "That SCIM group was not found.");
    this.store.putRecord({ id, tenantId, kind: "scim-group", json: { ...existing, members: [], meta: { ...existing.meta, lastModified: nowIso() } } });
    return { id, deleted: true };
  }

  private syncScimMembership(tenantId: string, user: ScimUser) {
    const groups = this.scimGroups(tenantId).filter((group) => group.members.some((member) => member.value === user.id));
    user.groups = groups.map((group) => group.displayName);
    this.store.putRecord({ id: user.id, tenantId, kind: "scim-user", json: user });
    const maps = [...this.oidcConfig(tenantId).roleMaps, ...this.samlConfig(tenantId).roleMaps];
    const role = user.active ? (maps.length ? (["admin", "approver", "auditor", "requester"] as const).find((item) => maps.some((map) => map.role === item && user.groups.map((name) => name.toLowerCase()).includes(map.group.toLowerCase()))) || "requester" : "requester") : "requester";
    const memberId = user.userName.toLowerCase();
    const current = this.store.membership(tenantId, memberId);
    if (!user.active) {
      if (current) this.store.deleteMembership(tenantId, memberId);
      return;
    }
    this.store.insertMembership({ id: current?.id || newId("mem"), tenantId, memberId, role });
  }

  private scimPatch(resource: Record<string, unknown>, body: Record<string, unknown>) {
    try {
      return applyPatch(resource, body);
    } catch (error) {
      throw new ServiceError(400, error instanceof Error ? error.message : "That SCIM patch was refused.");
    }
  }

  private assertAdminActor(actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role && actor.role !== "admin") throw new ServiceError(403, "Only an administrator can change authentication settings.");
  }

  pinState(tenantId: string, endpointId = "") {
    const tenant = this.requireTenant(tenantId);
    if (endpointId) {
      const endpoint = this.ownedEndpoint(tenantId, endpointId);
      return { tenant: publicPinState(tenant.uninstallPinHash), endpoint: publicPinState(endpoint.uninstallPinHash) };
    }
    return { tenant: publicPinState(tenant.uninstallPinHash) };
  }

  setUninstallPin(tenantId: string, pin: string, actor: Actor, endpointId = "") {
    this.assertAdminActor(actor);
    const hash = hashPin(pin);
    if (endpointId) {
      const endpoint = this.ownedEndpoint(tenantId, endpointId);
      endpoint.uninstallPinHash = hash;
      this.store.updateEndpoint(endpoint);
      this.audit(tenantId, endpoint.id, "endpoint.pin.rotated", "audit", actor.label, `Uninstall PIN rotated for ${endpoint.hostname}`, {}, deviceBlank());
      return publicPinState(hash);
    }
    const tenant = this.requireTenant(tenantId);
    tenant.uninstallPinHash = hash;
    this.store.updateTenant(tenant);
    this.audit(tenantId, "", "tenant.pin.rotated", "audit", actor.label, "Organization uninstall PIN rotated", {}, deviceBlank());
    return publicPinState(hash);
  }

  verifyUninstallPin(tenantId: string, pin: string, endpointId = "") {
    const tenant = this.requireTenant(tenantId);
    const endpoint = endpointId ? this.ownedEndpoint(tenantId, endpointId) : undefined;
    const stored = endpoint?.uninstallPinHash || tenant.uninstallPinHash || "";
    if (!stored) return { ok: true, required: false };
    const ok = verifyPin(pin, stored);
    if (!ok && endpoint) {
      this.audit(tenantId, endpoint.id, "endpoint.tamper.attempt", "block", endpoint.hostname, `Unauthorized stop or uninstall attempt on ${endpoint.hostname}`, {}, deviceBlank());
    }
    return { ok, required: true };
  }

  issueBreakGlassCode(tenantId: string, input: { endpointId: string; minutes: number; reason: string; ticket: string }, actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role && actor.role !== "admin" && actor.role !== "approver") throw new ServiceError(403, "Only an administrator or approver can issue a break-glass code.");
    const endpoint = this.ownedEndpoint(tenantId, input.endpointId);
    if (endpoint.revokedAt) throw new ServiceError(409, "That computer was revoked.");
    const issued = issueBreakGlass({ endpointId: endpoint.id, minutes: input.minutes, reason: input.reason, ticket: input.ticket });
    this.store.putRecord({
      id: newId("bg"), tenantId, kind: "break-glass",
      json: { endpointId: endpoint.id, nonce: issued.claims.nonce, exp: issued.claims.exp, reason: issued.claims.reason, ticket: issued.claims.ticket, issuedAt: nowIso(), issuedBy: actor.label, usedAt: "" },
    });
    this.audit(tenantId, endpoint.id, "breakglass.issued", "allow", actor.label, `Break-glass code issued for ${endpoint.hostname} ticket ${issued.claims.ticket}`, {}, deviceBlank());
    return { token: issued.token, expiresAt: new Date(issued.claims.exp * 1000).toISOString(), endpointId: endpoint.id, hostname: endpoint.hostname };
  }

  reportBreakGlass(endpoint: Endpoint, token: string) {
    const checked = verifyBreakGlass(publicKeyRaw(), endpoint.id, token, Math.floor(Date.now() / 1000));
    if (!checked.ok) throw new ServiceError(400, checked.reason);
    const rows = this.store.listRecords(endpoint.tenantId, "break-glass");
    const row = rows.find((item) => (item.json as { nonce?: string }).nonce === checked.claims.nonce);
    if (row) {
      const json = row.json as { usedAt?: string };
      if (json.usedAt) throw new ServiceError(400, "That code was already used.");
      this.store.putRecord({ ...row, json: { ...json, usedAt: nowIso() } });
    }
    this.audit(endpoint.tenantId, endpoint.id, "breakglass.used", "allow", endpoint.hostname, `Offline break-glass unlock used on ${endpoint.hostname}`, {}, deviceBlank());
    return { ok: true, expiresAt: new Date(checked.claims.exp * 1000).toISOString() };
  }

  recordForensics(endpoint: Endpoint, records: { sha256?: string; name?: string; size?: number; user?: string; serial?: string; timestamp?: string; copied?: boolean }[]) {
    this.touch(endpoint);
    const stored = [];
    for (const item of records.slice(0, 100)) {
      const sha256hex = String(item.sha256 || "").toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(sha256hex)) continue;
      const row = {
        id: newId("fx"),
        sha256: sha256hex,
        name: clip(item.name || "", 180),
        size: Math.max(0, Math.min(Number(item.size) || 0, 32 << 20)),
        user: clip(item.user || endpoint.consoleUser || "", 180),
        serial: clip(item.serial || "", 128),
        timestamp: clip(item.timestamp || nowIso(), 40),
        copied: Boolean(item.copied),
        endpointId: endpoint.id,
        hostname: endpoint.hostname,
      };
      this.store.putRecord({ id: row.id, tenantId: endpoint.tenantId, kind: "forensics", json: row });
      this.audit(endpoint.tenantId, endpoint.id, "forensics.file", "audit", row.user || endpoint.hostname, `${row.name} ${row.sha256}`, {}, { vendorId: "", productId: "", serial: row.serial, class: "storage", name: row.name });
      stored.push(row);
    }
    return { stored: stored.length };
  }

  forensicsView(tenantId: string) {
    return this.store.listRecords(tenantId, "forensics").map((row) => row.json as { id: string; sha256: string; name: string; size: number; user: string; serial: string; timestamp: string; copied: boolean; endpointId: string; hostname: string }).sort((a, b) => b.timestamp.localeCompare(a.timestamp));
  }

  forensicsCsv(tenantId: string) {
    const lines = ["when,file,sha256,size,user,serial,computer,copied"];
    for (const row of this.forensicsView(tenantId)) {
      lines.push([row.timestamp, row.name, row.sha256, String(row.size), row.user, row.serial, row.hostname, row.copied ? "yes" : "no"].map(csvCell).join(","));
    }
    return `${lines.join("\r\n")}\r\n`;
  }

  patchSettings(tenantId: string): PatchSettings {
    const row = this.store.listRecords(tenantId, PATCH_SETTINGS_KIND)[0];
    return { ...defaultPatchSettings(), ...((row?.json || {}) as Partial<PatchSettings>) };
  }

  savePatchSettings(tenantId: string, input: Partial<PatchSettings>, actor: Actor) {
    this.assertAdmin(actor);
    this.requireTenant(tenantId);
    const current = this.patchSettings(tenantId);
    const next: PatchSettings = {
      maxDeferHours: Math.max(1, Math.min(72, Math.round(Number(input.maxDeferHours ?? current.maxDeferHours)))),
      maxDeferrals: Math.max(0, Math.min(20, Math.round(Number(input.maxDeferrals ?? current.maxDeferrals)))),
      rebootDeferralHours: Array.isArray(input.rebootDeferralHours) ? input.rebootDeferralHours.map((item) => Math.max(1, Math.min(24, Math.round(Number(item))))).slice(0, 6) : current.rebootDeferralHours,
      rings: {
        Pilot: Array.isArray(input.rings?.Pilot) ? input.rings!.Pilot.map(String).slice(0, 500) : current.rings.Pilot,
        Broad: Array.isArray(input.rings?.Broad) ? input.rings!.Broad.map(String).slice(0, 2000) : current.rings.Broad,
        All: Array.isArray(input.rings?.All) ? input.rings!.All.map(String).slice(0, 5000) : current.rings.All,
      },
    };
    this.store.putRecord({ id: `patchset_${tenantId}`, tenantId, kind: PATCH_SETTINGS_KIND, json: next });
    return next;
  }

  ingestPatchInventory(endpoint: Endpoint, input: PatchInventoryInput) {
    this.touch(endpoint);
    const normalized = normalizeInventory(input);
    const inventory: PatchInventory = { ...normalized, endpointId: endpoint.id, hostname: endpoint.hostname };
    this.store.putRecord({ id: `patchinv_${endpoint.id}`, tenantId: endpoint.tenantId, kind: PATCH_INVENTORY_KIND, json: inventory });
    return inventory;
  }

  patchInventory(tenantId: string, endpointId: string): PatchInventory | undefined {
    const row = this.store.listRecords(tenantId, PATCH_INVENTORY_KIND).find((item) => item.id === `patchinv_${endpointId}`);
    return row ? row.json as PatchInventory : undefined;
  }

  patchInventories(tenantId: string): PatchInventory[] {
    return this.store.listRecords(tenantId, PATCH_INVENTORY_KIND).map((row) => row.json as PatchInventory);
  }

  patchOverview(tenantId: string, query = "", includeHidden = false) {
    this.maintainFleet(tenantId);
    const needle = query.trim().toLowerCase();
    const liveIds = new Set((includeHidden ? this.store.listEndpoints(tenantId) : liveEndpoints(this.store.listEndpoints(tenantId))).map((row) => row.id));
    const inventories = this.patchInventories(tenantId).filter((row) => liveIds.has(row.endpointId) && (!needle || row.hostname.toLowerCase().includes(needle) || row.apps.some((app) => app.name.toLowerCase().includes(needle))));
    const endpoints = includeHidden ? this.store.listEndpoints(tenantId) : liveEndpoints(this.store.listEndpoints(tenantId));
    const rows = endpoints.map((endpoint) => ({
      hostname: endpoint.hostname,
      endpointId: endpoint.id,
      inventory: this.patchInventory(tenantId, endpoint.id) || normalizeInventory({}),
    }));
    return { ...fleetPatchOverview(rows), inventories, endpointRows: rows };
  }

  softwareInventory(tenantId: string, query = "", includeHidden = false) {
    this.maintainFleet(tenantId);
    const liveIds = new Set((includeHidden ? this.store.listEndpoints(tenantId) : liveEndpoints(this.store.listEndpoints(tenantId))).map((row) => row.id));
    const needle = query.trim().toLowerCase();
    return softwareInventoryRows(this.patchInventories(tenantId).filter((row) => liveIds.has(row.endpointId))).filter((row) => !needle || `${row.hostname} ${row.name} ${row.publisher} ${row.version}`.toLowerCase().includes(needle));
  }

  softwareInventoryCsv(tenantId: string, query = "") {
    return inventoryCsv(this.softwareInventory(tenantId, query));
  }

  patchPackages(tenantId: string): PatchPackage[] {
    return this.store.listRecords(tenantId, PATCH_PACKAGE_KIND).map((row) => row.json as PatchPackage).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async uploadPatchPackage(tenantId: string, input: { filename: string; bytes: Buffer; silentArgs?: unknown; successExitCodes?: unknown }, actor: Actor) {
    this.assertAdmin(actor);
    this.requireTenant(tenantId);
    const bytes = input.bytes;
    if (!bytes?.length) throw new ServiceError(400, "Choose an installer file.");
    if (bytes.length > patchMaxBytes()) throw new ServiceError(413, "That package is larger than the configured upload limit.");
    const extension = packageExtension(input.filename);
    const storedName = packageFileName(newId("pkg"), extension);
    const stored = await putPackageBytes({ backend: patchBackend(), dir: patchPackageDir(), storedName, bytes });
    const record: PatchPackage = {
      id: newId("pkg"), tenantId, name: clip(input.filename.replace(/\.(msi|exe|msix)$/i, ""), 120) || storedName,
      originalName: clip(input.filename, 180), storedName: stored.storedName, extension,
      sha256: stored.sha256, size: stored.size, silentArgs: parseInstallArgv(input.silentArgs || []),
      successExitCodes: successExitCodes(input.successExitCodes), createdAt: nowIso(), createdBy: actor.label,
    };
    this.store.putRecord({ id: record.id, tenantId, kind: PATCH_PACKAGE_KIND, json: record });
    this.audit(tenantId, "", "patch.package.created", "allow", actor.label, `Uploaded ${record.originalName} sha256 ${record.sha256}`, {}, deviceBlank());
    return record;
  }

  async deletePatchPackage(tenantId: string, packageId: string, actor: Actor) {
    this.assertAdmin(actor);
    const record = this.patchPackages(tenantId).find((item) => item.id === packageId);
    if (!record) throw new ServiceError(404, "That package was not found.");
    await deletePackageBytes({ backend: patchBackend(), dir: patchPackageDir(), storedName: record.storedName });
    this.store.deleteRecord(record.id);
    this.audit(tenantId, "", "patch.package.deleted", "allow", actor.label, `Deleted ${record.originalName}`, {}, deviceBlank());
    return { ok: true };
  }

  createPatchJob(tenantId: string, input: { kind?: string; mode?: string; packageIds?: string[]; kbs?: string[]; packageId?: string; target?: { kind?: string; endpointId?: string; groupId?: string; ring?: string }; maintenance?: MaintenanceWindow | null }, actor: Actor, catalogDeploy = false) {
    if (catalogDeploy) this.assertPatchOperator(actor);
    else this.assertAdmin(actor);
    this.requireTenant(tenantId);
    const kind = input.kind === "scan" || input.kind === "package" ? input.kind : "patch";
    const mode = kind === "scan" ? "scan" : kind === "package" ? "package" : input.mode === "wua" ? "wua" : "winget";
    const packageIds = (input.packageIds || []).map((item) => assertWingetId(item));
    const kbs = (input.kbs || []).map((item) => clip(String(item).toUpperCase(), 32)).filter((item) => /^KB[0-9]{4,10}$/.test(item));
    if (mode === "winget" && kind === "patch" && packageIds.length === 0) {
      // Empty packageIds means upgrade all outdated winget apps discovered on the endpoint.
    }
    let target: PatchJobTarget = { kind: "all" };
    if (input.target?.kind === "endpoint" || input.target?.endpointId) target = { kind: "endpoint", endpointId: clip(input.target.endpointId || "", 80) };
    else if (input.target?.kind === "group" || input.target?.groupId) target = { kind: "group", groupId: clip(input.target.groupId || "", 80) };
    else if (input.target?.kind === "ring" || input.target?.ring) {
      const ring = input.target.ring === "Broad" || input.target.ring === "All" ? input.target.ring : "Pilot";
      target = { kind: "ring", ring };
    }
    if (kind === "package") {
      const pack = this.patchPackages(tenantId).find((item) => item.id === input.packageId);
      if (!pack) throw new ServiceError(404, "That package was not found.");
    }
    const job: PatchJob = {
      id: newId("pjob"), tenantId, kind, mode, packageIds, kbs, packageId: clip(input.packageId || "", 80),
      target, maintenance: input.maintenance || null, status: "queued", createdAt: nowIso(), createdBy: actor.label,
      ring: target.kind === "ring" ? target.ring : "",
    };
    this.store.putRecord({ id: job.id, tenantId, kind: PATCH_JOB_KIND, json: job });
    const settings = this.patchSettings(tenantId);
    for (const endpoint of this.store.listEndpoints(tenantId).filter((row) => !row.revokedAt && this.jobTargets(job, row, settings))) {
      this.putPatchExec(job, endpoint, { status: "queued", exitCode: 0, detail: "", rebootRequired: false, output: "" });
    }
    this.audit(tenantId, target.kind === "endpoint" ? target.endpointId : "", "patch.job.created", "allow", actor.label, `${kind} job ${job.id} for ${target.kind}`, {}, deviceBlank());
    return job;
  }

  private patchExecId(jobId: string, endpointId: string) {
    return `pjx_${jobId}_${endpointId}`;
  }

  private putPatchExec(job: PatchJob, endpoint: Endpoint, input: { status: string; exitCode: number; detail: string; rebootRequired: boolean; output: string; startedAt?: string; finishedAt?: string }) {
    const id = this.patchExecId(job.id, endpoint.id);
    const existing = this.store.listRecords(job.tenantId, PATCH_EXEC_KIND).find((row) => row.id === id)?.json as { queuedAt?: string } | undefined;
    this.store.putRecord({
      id, tenantId: job.tenantId, kind: PATCH_EXEC_KIND,
      json: {
        jobId: job.id, endpointId: endpoint.id, hostname: endpoint.hostname, status: input.status,
        exitCode: input.exitCode, detail: input.detail, rebootRequired: input.rebootRequired, output: input.output,
        queuedAt: existing?.queuedAt || nowIso(), startedAt: input.startedAt || "", finishedAt: input.finishedAt || "",
      },
    });
  }

  private patchExec(job: PatchJob, endpointId: string) {
    return this.store.listRecords(job.tenantId, PATCH_EXEC_KIND).find((row) => row.id === this.patchExecId(job.id, endpointId))?.json as {
      jobId: string; endpointId: string; status: string; exitCode: number; detail: string; rebootRequired: boolean; output: string;
    } | undefined;
  }

  private targetedPatchEndpoints(job: PatchJob) {
    const settings = this.patchSettings(job.tenantId);
    return this.store.listEndpoints(job.tenantId).filter((row) => !row.revokedAt && this.jobTargets(job, row, settings));
  }

  private refreshPatchJobStatus(job: PatchJob) {
    const targets = this.targetedPatchEndpoints(job);
    const rows = targets.map((endpoint) => this.patchExec(job, endpoint.id));
    const pending = rows.filter((row) => !row || row.status === "queued" || row.status === "pending" || row.status === "running").length;
    const failed = rows.filter((row) => row && (row.status === "failed")).length;
    const completed = rows.filter((row) => row && (row.status === "completed" || row.status === "succeeded")).length;
    if (pending > 0) job.status = completed + failed > 0 ? "running" : "queued";
    else if (failed > 0 && completed > 0) job.status = "partial_failure";
    else if (failed > 0) job.status = "failed";
    else job.status = "completed";
    this.store.putRecord({ id: job.id, tenantId: job.tenantId, kind: PATCH_JOB_KIND, json: job });
    return job.status;
  }

  patchJobs(tenantId: string): PatchJob[] {
    return this.store.listRecords(tenantId, PATCH_JOB_KIND).map((row) => row.json as PatchJob).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  pendingPatchJobs(endpoint: Endpoint) {
    const settings = this.patchSettings(endpoint.tenantId);
    return this.patchJobs(endpoint.tenantId).filter((job) => job.status === "queued" || job.status === "running").filter((job) => this.jobTargets(job, endpoint, settings)).filter((job) => {
      const exec = this.patchExec(job, endpoint.id);
      return !exec || exec.status === "queued" || exec.status === "pending" || exec.status === "running";
    }).filter((job) => inMaintenanceWindow(job.maintenance)).map((job) => this.signedPatchJob(endpoint, job));
  }

  signedPatchJob(endpoint: Endpoint, job: PatchJob) {
    const pack = job.packageId ? this.patchPackages(endpoint.tenantId).find((item) => item.id === job.packageId) : undefined;
    const download = pack ? packageDownloadUrl(pack.storedName, pack.sha256) : { url: "", expiresAt: 0, via: "local" as const };
    const payload = {
      jobId: job.id, kind: job.kind, mode: job.mode, packageIds: job.packageIds, kbs: job.kbs,
      package: pack ? { id: pack.id, storedName: pack.storedName, sha256: pack.sha256, size: pack.size, silentArgs: pack.silentArgs, successExitCodes: pack.successExitCodes, extension: pack.extension, downloadUrl: download.url, downloadVia: download.via } : null,
      endpointId: endpoint.id, tenantId: endpoint.tenantId, expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(), reboot: this.patchSettings(endpoint.tenantId),
    };
    return { ...payload, ...signCanonical(payload) };
  }

  async agentPatchPackage(endpoint: Endpoint, packageId: string) {
    const pack = this.patchPackages(endpoint.tenantId).find((item) => item.id === packageId);
    if (!pack) throw new ServiceError(404, "That package was not found.");
    const bytes = await getPackageBytes({ backend: patchBackend(), dir: patchPackageDir(), storedName: pack.storedName });
    if (sha256Package(bytes) !== pack.sha256) throw new ServiceError(409, "The stored package hash does not match the pinned SHA-256.");
    return { pack, bytes };
  }

  reportPatchJob(endpoint: Endpoint, input: { jobId?: string; status?: string; exitCode?: number; detail?: string; rebootRequired?: boolean; results?: unknown }) {
    const job = this.patchJobs(endpoint.tenantId).find((item) => item.id === input.jobId);
    if (!job) throw new ServiceError(404, "That patch job was not found.");
    if (!this.jobTargets(job, endpoint, this.patchSettings(endpoint.tenantId))) throw new ServiceError(403, "That endpoint is not targeted by this patch job.");
    const ok = input.status === "completed" || input.status === "succeeded";
    const status = ok ? "completed" : "failed";
    this.putPatchExec(job, endpoint, {
      status, exitCode: Number(input.exitCode) || 0, detail: clip(String(input.detail || ""), 500),
      rebootRequired: Boolean(input.rebootRequired), output: clip(JSON.stringify(input.results || []), 2000),
      startedAt: nowIso(), finishedAt: nowIso(),
    });
    const fleet = this.refreshPatchJobStatus(job);
    this.store.putRecord({
      id: newId("pjr"), tenantId: endpoint.tenantId, kind: PATCH_RESULT_KIND,
      json: { jobId: job.id, endpointId: endpoint.id, hostname: endpoint.hostname, status, exitCode: Number(input.exitCode) || 0, detail: clip(String(input.detail || ""), 500), rebootRequired: Boolean(input.rebootRequired), at: nowIso(), results: input.results || [] },
    });
    if (fleet === "completed" || fleet === "failed" || fleet === "partial_failure") {
      this.audit(endpoint.tenantId, endpoint.id, fleet === "completed" ? "patch.job.completed" : "patch.job.failed", fleet === "completed" ? "allow" : "block", endpoint.hostname, clip(String(input.detail || job.id), 300), {}, deviceBlank());
    }
    return { ok: true, status: fleet };
  }

  patchJobHistory(tenantId: string, endpointId = "") {
    return this.store.listRecords(tenantId, PATCH_RESULT_KIND).map((row) => row.json as { jobId: string; endpointId: string; hostname: string; status: string; exitCode: number; detail: string; rebootRequired: boolean; at: string }).filter((row) => !endpointId || row.endpointId === endpointId).sort((a, b) => b.at.localeCompare(a.at));
  }

  patchStorageCard() {
    return { ...patchStorageStatus(), proxy: this.publicPatchProxy() };
  }

  patchProxySettings(tenantId: string): PatchProxySettings {
    const row = this.store.listRecords(tenantId, "patch-proxy")[0];
    const stored = (row?.json || {}) as Partial<PatchProxySettings>;
    const envUrl = (process.env.PATCH_UPSTREAM_PROXY_URL || "").trim();
    const envToken = (process.env.PATCH_UPSTREAM_PROXY_TOKEN || "").trim();
    const url = stored.url || envUrl;
    const tokenSealed = stored.tokenSealed || (envToken ? encryptSecret(envToken, secretKey() || "portcrest-patch-proxy") : "");
    return { url, tokenSealed, tokenSet: Boolean(stored.tokenSet || envToken || stored.tokenSealed) };
  }

  publicPatchProxy(tenantId = "") {
    const settings = tenantId ? this.patchProxySettings(tenantId) : {
      url: (process.env.PATCH_UPSTREAM_PROXY_URL || "").trim(),
      tokenSealed: "",
      tokenSet: Boolean((process.env.PATCH_UPSTREAM_PROXY_TOKEN || "").trim()),
    };
    return publicProxySettings(settings);
  }

  savePatchProxy(tenantId: string, input: { url?: string; token?: string }, actor: Actor) {
    this.assertAdmin(actor);
    this.requireTenant(tenantId);
    const current = this.patchProxySettings(tenantId);
    const url = String(input.url || "").trim() ? validateProxyBase(String(input.url)) : "";
    const incoming = String(input.token || "");
    const tokenSealed = !incoming || incoming === "••••••••" ? current.tokenSealed : encryptSecret(incoming, secretKey() || "portcrest-patch-proxy");
    const next: PatchProxySettings = { url, tokenSealed, tokenSet: Boolean(tokenSealed) };
    this.store.putRecord({ id: `patchproxy_${tenantId}`, tenantId, kind: "patch-proxy", json: next });
    this.audit(tenantId, "", "patch.proxy.saved", "allow", actor.label, url ? `Saved upstream patch proxy ${url}` : "Cleared upstream patch proxy", {}, deviceBlank());
    return publicProxySettings(next);
  }

  async testPatchProxy(tenantId: string, actor: Actor) {
    this.assertAdmin(actor);
    const settings = this.patchProxySettings(tenantId);
    if (!settings.url) throw new ServiceError(400, "Set PATCH_UPSTREAM_PROXY_URL before testing the upstream proxy.");
    const token = settings.tokenSealed ? decryptSecret(settings.tokenSealed, secretKey() || "portcrest-patch-proxy") : (process.env.PATCH_UPSTREAM_PROXY_TOKEN || "");
    return testUpstreamProxy(settings.url, token);
  }

  async cachePatchPackage(tenantId: string, input: { url: string; filename?: string; sha256?: string; silentArgs?: unknown; successExitCodes?: unknown }, actor: Actor) {
    this.assertAdmin(actor);
    this.requireTenant(tenantId);
    const settings = this.patchProxySettings(tenantId);
    const token = settings.tokenSealed ? decryptSecret(settings.tokenSealed, secretKey() || "portcrest-patch-proxy") : (process.env.PATCH_UPSTREAM_PROXY_TOKEN || "");
    const bytes = await fetchVendorInstaller({
      vendorUrl: input.url,
      proxyUrl: settings.url || process.env.PATCH_UPSTREAM_PROXY_URL,
      proxyToken: token,
      maxBytes: patchMaxBytes(),
    });
    const digest = sha256Package(bytes);
    if (input.sha256 && input.sha256.toLowerCase() !== digest) throw new ServiceError(409, "The downloaded package hash does not match the expected SHA-256.");
    const filename = input.filename || input.url.split("/").pop() || "package.msi";
    return this.uploadPatchPackage(tenantId, { filename, bytes, silentArgs: input.silentArgs, successExitCodes: input.successExitCodes }, actor);
  }

  packageLibrary(tenantId: string) {
    this.requireTenant(tenantId);
    const inventories = this.patchInventories(tenantId);
    const packages = this.patchPackages(tenantId);
    return {
      categories: ["All", "Browsers", "PDF & Docs", "Admin & Transfer", "Utilities", "Dev & Comms"],
      hosts: catalogHostnames(),
      packages: PACKAGE_LIBRARY.map((entry) => this.publicCatalogRow(entry, packages, inventories)),
    };
  }

  private publicCatalogRow(entry: PackageLibraryEntry, packages: PatchPackage[], inventories: PatchInventory[]) {
    const cached = packages.find((item) => item.catalogId === entry.id);
    const counts = catalogInstallCounts(inventories, entry.detectName);
    return {
      ...entry,
      cacheStatus: cached ? "cached" as const : "missing" as const,
      cachedPackageId: cached?.id || "",
      cachedSize: cached?.size || 0,
      cachedSha256: cached?.sha256 || "",
      cachedAt: cached?.createdAt || "",
      installedCount: counts.installed,
      missingCount: counts.missing,
    };
  }

  async importCatalogPackage(tenantId: string, input: { catalogId?: string; url?: string; refresh?: boolean }, actor: Actor) {
    this.assertPatchOperator(actor);
    this.requireTenant(tenantId);
    if (input.url) throw new ServiceError(400, "Catalog import accepts a catalog id, not a download URL.");
    let catalogId: string;
    try {
      catalogId = assertCatalogId(String(input.catalogId || ""));
    } catch (error) {
      throw new ServiceError(400, error instanceof Error ? error.message : "That catalog package was not found.");
    }
    const entry = catalogEntry(catalogId)!;
    const existing = this.patchPackages(tenantId).find((item) => item.catalogId === entry.id);
    if (existing && !input.refresh) return existing;
    const bytes = await this.downloadCatalogInstaller(tenantId, entry);
    if (existing && input.refresh) {
      return this.replaceCatalogPackage(tenantId, existing, entry, bytes, actor);
    }
    const saved = await this.storeCatalogPackage(tenantId, entry, bytes, actor);
    return saved;
  }

  async deployCatalogPackage(tenantId: string, input: { catalogId?: string; target?: { kind?: string; endpointId?: string; groupId?: string; ring?: string } }, actor: Actor) {
    this.assertPatchOperator(actor);
    let catalogId: string;
    try {
      catalogId = assertCatalogId(String(input.catalogId || ""));
    } catch (error) {
      throw new ServiceError(400, error instanceof Error ? error.message : "That catalog package was not found.");
    }
    const pack = this.patchPackages(tenantId).find((item) => item.catalogId === catalogId);
    if (!pack) throw new ServiceError(409, "Download this catalog package to the server before deploying it.");
    return this.createPatchJob(tenantId, { kind: "package", packageId: pack.id, target: input.target || { kind: "all" } }, actor, true);
  }

  private async downloadCatalogInstaller(tenantId: string, entry: PackageLibraryEntry): Promise<Buffer> {
    const settings = this.patchProxySettings(tenantId);
    const token = settings.tokenSealed ? decryptSecret(settings.tokenSealed, secretKey() || "portcrest-patch-proxy") : (process.env.PATCH_UPSTREAM_PROXY_TOKEN || "");
    const proxyUrl = settings.url || process.env.PATCH_UPSTREAM_PROXY_URL;
    const maxBytes = patchMaxBytes();
    let vendorUrl = entry.downloadUrl;
    try {
      if (entry.htmlInterstitial) {
        const page = await fetchVendorPage({ vendorUrl, proxyUrl, proxyToken: token, maxBytes: Math.min(maxBytes, 2 * 1024 * 1024) });
        if (looksLikeInstaller(page.bytes)) return page.bytes;
        vendorUrl = extractOfficialInstallerUrl(page.bytes.toString("utf8"), ["cdn.winscp.net", "winscp.net"]);
      }
      return await fetchVendorInstaller({ vendorUrl, proxyUrl, proxyToken: token, maxBytes });
    } catch (error) {
      const message = error instanceof Error ? error.message : "The installer could not be downloaded.";
      throw new ServiceError(message.includes("HTTPS") || message.includes("not allowed") || message.includes("blocked") || message.includes("catalog") ? 400 : 502, message);
    }
  }

  private async storeCatalogPackage(tenantId: string, entry: PackageLibraryEntry, bytes: Buffer, actor: Actor) {
    if (!bytes?.length) throw new ServiceError(400, "The catalog installer download was empty.");
    if (bytes.length > patchMaxBytes()) throw new ServiceError(413, "That package is larger than the configured upload limit.");
    const extension = packageExtension(entry.filename);
    const storedName = packageFileName(newId("pkg"), extension);
    const stored = await putPackageBytes({ backend: patchBackend(), dir: patchPackageDir(), storedName, bytes });
    const record: PatchPackage = {
      id: newId("pkg"), tenantId, name: entry.name, originalName: entry.filename, storedName: stored.storedName, extension,
      sha256: stored.sha256, size: stored.size, silentArgs: parseInstallArgv(entry.silentInstallArgs),
      successExitCodes: successExitCodes(entry.rebootBehavior === "if-required" ? [0, 3010] : [0]),
      createdAt: nowIso(), createdBy: actor.label, catalogId: entry.id, sourceUrl: entry.downloadUrl,
    };
    this.store.putRecord({ id: record.id, tenantId, kind: PATCH_PACKAGE_KIND, json: record });
    this.audit(tenantId, "", "patch.catalog.cached", "allow", actor.label, `Cached ${entry.name} sha256 ${record.sha256}`, {}, deviceBlank());
    return record;
  }

  private async replaceCatalogPackage(tenantId: string, existing: PatchPackage, entry: PackageLibraryEntry, bytes: Buffer, actor: Actor) {
    const previous = existing.storedName;
    const saved = await this.storeCatalogPackage(tenantId, entry, bytes, actor);
    this.store.deleteRecord(existing.id);
    if (previous !== saved.storedName) {
      await deletePackageBytes({ backend: patchBackend(), dir: patchPackageDir(), storedName: previous });
    }
    this.audit(tenantId, "", "patch.catalog.refreshed", "allow", actor.label, `Refreshed ${entry.name} sha256 ${saved.sha256}`, {}, deviceBlank());
    return saved;
  }

  streamPatchDownload(storedName: string, sha256: string, rangeHeader: string | null) {
    const pack = this.store.listTenants().flatMap((tenant) => this.patchPackages(tenant.id)).find((item) => item.storedName === storedName);
    if (!pack || pack.sha256 !== sha256) throw new ServiceError(404, "That package was not found.");
    if (patchBackend() !== "local") throw new ServiceError(400, "Range downloads are served from local package storage.");
    const opened = openPackageFile({ backend: "local", dir: patchPackageDir(), storedName: pack.storedName });
    return streamPackageResponse({ file: opened.path, size: opened.size, sha256: pack.sha256, storedName: pack.storedName, rangeHeader });
  }

  endpointPatchPosture(endpoint: { id: string; tenantId: string }) {
    const inventory = this.patchInventory(endpoint.tenantId, endpoint.id);
    if (!inventory) return { missingCriticalPatches: 0, missingImportantPatches: 0, oldestCriticalPatchDays: 0, rebootPending: false, flags: [] as string[] };
    return {
      missingCriticalPatches: inventory.missingCriticalPatches,
      missingImportantPatches: inventory.missingImportantPatches,
      oldestCriticalPatchDays: inventory.oldestCriticalPatchDays,
      rebootPending: inventory.rebootPending,
      flags: patchPostureFlags(inventory),
    };
  }

  private jobTargets(job: PatchJob, endpoint: Endpoint, settings: PatchSettings): boolean {
    if (job.target.kind === "all") return true;
    if (job.target.kind === "endpoint") return job.target.endpointId === endpoint.id;
    if (job.target.kind === "group") return (endpoint.groupIds || []).includes(job.target.groupId);
    const ring = job.target.ring;
    if (ring === "All") return true;
    const members = settings.rings[ring] || [];
    if (members.length === 0) return ring === "Pilot" ? endpoint.hostname.toLowerCase().includes("pilot") || endpoint.sample : true;
    return members.includes(endpoint.id) || members.includes(endpoint.hostname);
  }

  accessFor(tenantId: string, actor: { memberId: string; role?: string; email?: string }) {
    this.requireTenant(tenantId);
    return resolveAccess(this.store, actor, tenantId);
  }

  requirePermission(tenantId: string, actor: Actor, permission: Permission, target?: ScopeTarget) {
    const access = this.accessFor(tenantId, actor);
    if (!hasPermission(access, permission)) throw new ServiceError(403, missingPermissionMessage(permission));
    if (target && !scopeAllows(access.scope, target)) throw new ServiceError(403, scopeDeniedMessage());
    return access;
  }

  scopeTargetForEndpoint(tenantId: string, endpointId: string): ScopeTarget {
    const endpoint = this.ownedEndpoint(tenantId, endpointId);
    return { endpointId: endpoint.id, hostname: endpoint.hostname, groupIds: endpoint.groupIds || [] };
  }

  scopeTargetForPolicy(tenantId: string, policyId: string): ScopeTarget {
    const policy = this.ownedPolicy(tenantId, policyId);
    return { policyGroupIds: policy.document.scope?.groupIds || [], groupIds: policy.document.scope?.groupIds || [] };
  }

  listPolicyVersions(tenantId: string, policyId: string) {
    this.requireTenant(tenantId);
    const policy = this.ownedPolicy(tenantId, policyId);
    this.ensurePolicyVersion(policy);
    return this.policyVersions(tenantId, policyId).map(publicVersion);
  }

  comparePolicyVersions(tenantId: string, policyId: string, fromVersion: number, toVersion: number) {
    this.requireTenant(tenantId);
    const policy = this.ownedPolicy(tenantId, policyId);
    this.ensurePolicyVersion(policy);
    const from = this.policyVersion(tenantId, policyId, fromVersion);
    const to = this.policyVersion(tenantId, policyId, toVersion);
    if (!from || !to) throw new ServiceError(404, "That policy version was not found.");
    return diffPolicies(from.snapshot, to.snapshot, from.version, to.version);
  }

  rollbackPolicy(tenantId: string, policyId: string, version: number, actor: Actor, reason = "") {
    this.assertNotAuditor(actor);
    this.requirePermission(tenantId, actor, "policy:write");
    const policy = this.ownedPolicy(tenantId, policyId);
    this.ensurePolicyVersion(policy);
    const target = this.policyVersion(tenantId, policyId, version);
    if (!target) throw new ServiceError(404, "That policy version was not found.");
    if (target.version === policy.version) throw new ServiceError(400, "That version is already the current policy.");
    const restored = structuredClone(target.snapshot);
    policy.name = restored.name;
    policy.priority = restored.priority;
    policy.document = completePolicy(restored.document);
    policy.archived = restored.archived;
    policy.version += 1;
    policy.updatedAt = nowIso();
    const summary = clip(reason, 200) || `Rolled back to version ${target.version}`;
    this.writePolicy(policy, actor.label, summary);
    this.audit(tenantId, "", "policy.rolled_back", "allow", actor.label, `${summary} on ${policy.name}`, {}, deviceBlank());
    this.emitNotify(tenantId, "policy.rolled_back", `${policy.name} rolled back to version ${target.version}`, { policyId: policy.id, fromVersion: target.version, version: policy.version });
    return policy;
  }

  importPolicy(tenantId: string, policyId: string, input: { name?: string; document?: PolicyDocument; priority?: number }, actor: Actor) {
    this.requirePermission(tenantId, actor, "policy:write");
    const saved = this.savePolicy(tenantId, policyId, input, actor);
    this.audit(tenantId, "", "policy.imported", "allow", actor.label, `Imported ${saved.name}`, {}, deviceBlank());
    return saved;
  }

  listConsoleUsers(tenantId: string, actor: Actor) {
    this.requirePermission(tenantId, actor, "rbac:manage");
    return {
      users: collectConsoleUsers(this.store, tenantId),
      roles: ["viewer", "approver", "operator", "admin"],
      localAuth: false,
    };
  }

  saveConsoleUserRole(tenantId: string, input: Record<string, unknown>, actor: Actor): ConsoleUser {
    const saved = this.saveRoleAssignment(tenantId, input, actor);
    const users = collectConsoleUsers(this.store, tenantId);
    return users.find((row) => row.memberId === saved.memberId) || {
      memberId: saved.memberId,
      name: saved.email || saved.memberId,
      email: saved.email,
      upn: saved.email,
      source: "Console",
      role: saved.role,
      canApprove: saved.role === "admin" || saved.role === "approver" || saved.role === "operator",
      status: "active",
      createdAt: saved.createdAt,
      lastSeenAt: saved.updatedAt,
    };
  }

  listRoleAssignments(tenantId: string) {
    this.requireTenant(tenantId);
    const assignments = listAssignments(this.store, tenantId).map(publicAssignment);
    return {
      roles: ["viewer", "approver", "operator", "admin"],
      permissions: ["policy:read", "policy:write", "approvals:decide", "endpoints:manage", "patches:manage", "webhooks:manage", "audit:read", "rbac:manage"],
      assignments,
    };
  }

  saveRoleAssignment(tenantId: string, input: Record<string, unknown>, actor: Actor) {
    this.requirePermission(tenantId, actor, "rbac:manage");
    const memberId = clip(String(input.memberId || ""), 120);
    const email = clip(String(input.email || ""), 180);
    const role = String(input.role || "");
    if (!memberId) throw new ServiceError(400, "Choose a person to assign.");
    if (!isBuiltinRole(role)) throw new ServiceError(400, "Choose viewer, approver, operator, or admin.");
    const existing = getAssignment(this.store, tenantId, memberId);
    const membership = this.store.membership(tenantId, memberId);
    const currentlyAdmin = existing?.role === "admin" || membership?.role === "admin";
    if (currentlyAdmin && role !== "admin" && this.tenantAdminCount(tenantId, memberId) === 0) {
      throw new ServiceError(400, "Keep at least one administrator for this organization.");
    }
    const now = nowIso();
    const row: RoleAssignment = {
      id: existing?.id || assignmentId(tenantId, memberId),
      tenantId,
      memberId,
      email: email || existing?.email || "",
      role: role as BuiltinRole,
      scope: normalizeScope(input.scope),
      assignedBy: actor.label,
      createdAt: existing?.createdAt || now,
      updatedAt: now,
    };
    this.store.putRecord({ id: row.id, tenantId, kind: ROLE_ASSIGNMENT_KIND, json: row });
    const mapped = membershipRoleFor(row.role);
    if (membership) this.store.insertMembership({ ...membership, role: mapped });
    else this.store.insertMembership({ id: newId("mem"), tenantId, memberId, role: mapped });
    this.audit(tenantId, "", "rbac.assigned", "allow", actor.label, `Assigned ${row.role} to ${row.email || row.memberId}`, {}, deviceBlank());
    return publicAssignment(row);
  }

  deleteRoleAssignment(tenantId: string, memberId: string, actor: Actor) {
    this.requirePermission(tenantId, actor, "rbac:manage");
    const existing = getAssignment(this.store, tenantId, memberId);
    if (!existing) throw new ServiceError(404, "That role assignment was not found.");
    const membership = this.store.membership(tenantId, memberId);
    const currentlyAdmin = existing.role === "admin" || membership?.role === "admin";
    if (currentlyAdmin && this.tenantAdminCount(tenantId, memberId) === 0) {
      throw new ServiceError(400, "Keep at least one administrator for this organization.");
    }
    this.store.deleteRecord(existing.id);
    if (membership) this.store.insertMembership({ ...membership, role: "viewer" });
    this.audit(tenantId, "", "rbac.removed", "allow", actor.label, `Removed the ${existing.role} assignment for ${existing.email || existing.memberId}`, {}, deviceBlank());
    return { ok: true };
  }

  private tenantAdminCount(tenantId: string, excludingMemberId = ""): number {
    const assignmentAdmins = new Set(listAssignments(this.store, tenantId).filter((row) => row.role === "admin" && row.memberId !== excludingMemberId).map((row) => row.memberId));
    for (const row of this.store.listTenantMemberships(tenantId)) {
      if (row.memberId === excludingMemberId) continue;
      if (row.role === "admin") assignmentAdmins.add(row.memberId);
    }
    return assignmentAdmins.size;
  }

  listNotifyChannels(tenantId: string) {
    this.requireTenant(tenantId);
    return this.notifyChannels(tenantId).map(publicChannel);
  }

  listNotifyDeliveries(tenantId: string) {
    this.requireTenant(tenantId);
    return this.store.listRecords(tenantId, NOTIFY_DELIVERY_KIND).map((row) => row.json as { id: string; channelId: string; eventType: string; statusCode: number; latencyMs: number; error: string; createdAt: string })
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, 100);
  }

  saveNotifyChannel(tenantId: string, input: Record<string, unknown>, actor: Actor) {
    this.requirePermission(tenantId, actor, "webhooks:manage");
    const id = String(input.id || "") || newId("nch");
    const existing = this.notifyChannels(tenantId).find((row) => row.id === id);
    const kind = channelKind(String(input.kind || existing?.kind || "webhook"));
    const url = keepSecret(String(input.url || ""), existing?.url || "");
    const secret = keepSecret(String(input.secret || ""), existing?.secret || "", input.clearSigningSecret === true || input.clearSigningSecret === "true" || input.clearSigningSecret === "1" || input.clearSigningSecret === "on");
    const smtpPass = keepSecret(String(input.smtpPass || ""), existing?.smtpPass || "", input.clearSmtpPassword === true || input.clearSmtpPassword === "true" || input.clearSmtpPassword === "1" || input.clearSmtpPassword === "on");
    if (kind !== "email" || url) {
      try {
        if (url) validateWebhookUrl(url);
      } catch (error) {
        throw new ServiceError(400, error instanceof Error ? error.message : "Enter a valid HTTPS webhook URL.");
      }
    }
    if (kind !== "email" && !url) throw new ServiceError(400, "Enter an HTTPS webhook URL.");
    const events = (Array.isArray(input.events) ? input.events : existing?.events || [...NOTIFY_EVENTS]).map(String).filter(isNotifyEvent);
    const row: NotifyChannel = {
      id,
      tenantId,
      name: clip(String(input.name || existing?.name || "Notification channel"), 80) || "Notification channel",
      kind,
      enabled: input.enabled === true || input.enabled === "true" || input.enabled === "1" || input.enabled === "on",
      events: events.length ? events : [...NOTIFY_EVENTS],
      url,
      secret,
      emailTo: clip(String(input.emailTo || existing?.emailTo || ""), 180),
      smtpHost: clip(String(input.smtpHost || existing?.smtpHost || ""), 180),
      smtpPort: Math.max(1, Math.min(65535, Number(input.smtpPort || existing?.smtpPort || 587) || 587)),
      smtpUser: clip(String(input.smtpUser || existing?.smtpUser || ""), 180),
      smtpPass,
      smtpFrom: clip(String(input.smtpFrom || existing?.smtpFrom || ""), 180),
      updatedAt: nowIso(),
    };
    if (input.enabled === undefined && existing) row.enabled = existing.enabled;
    if (input.enabled === undefined && !existing) row.enabled = false;
    this.store.putRecord({ id, tenantId, kind: NOTIFY_CHANNEL_KIND, json: row });
    this.audit(tenantId, "", "notify.channel_saved", "allow", actor.label, `Saved notification channel ${row.name}`, {}, deviceBlank());
    return publicChannel(row);
  }

  deleteNotifyChannel(tenantId: string, id: string, actor: Actor) {
    this.requirePermission(tenantId, actor, "webhooks:manage");
    const existing = this.notifyChannels(tenantId).find((row) => row.id === id);
    if (!existing) throw new ServiceError(404, "That notification channel was not found.");
    this.store.deleteRecord(id);
    this.audit(tenantId, "", "notify.channel_deleted", "allow", actor.label, "Deleted a notification channel", {}, deviceBlank());
    return { ok: true };
  }

  async testNotifyChannel(tenantId: string, id: string, actor: Actor) {
    this.requirePermission(tenantId, actor, "webhooks:manage");
    if (!notifyTestLimiter.allow(`${tenantId}:${actor.memberId}`)) throw new ServiceError(429, "Wait a minute before sending another test notification.");
    const channel = this.notifyChannels(tenantId).find((row) => row.id === id);
    if (!channel) throw new ServiceError(404, "That notification channel was not found.");
    if (!channel.enabled) throw new ServiceError(400, "Enable the channel before sending a test notification.");
    const payload: NotifyPayload = {
      event: "notification.test",
      tenantId,
      occurredAt: nowIso(),
      summary: "PortCrest test notification",
      data: { channelId: channel.id },
    };
    const result = await deliverChannel(channel, payload, notifyTransport || { fetch });
    this.recordDelivery(tenantId, channel.id, "notification.test", result);
    return { ok: !result.error, statusCode: result.statusCode, latencyMs: result.latencyMs, error: result.error };
  }

  private writePolicy(policy: StoredPolicy, actor: string, summary: string, insert = false) {
    if (insert) {
      this.store.insertPolicy(policy);
      this.snapshotPolicy(policy, actor, summary);
      return;
    }
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const latest = this.policyVersions(policy.tenantId, policy.id)[0]?.version || 0;
      if (policy.version <= latest) policy.version = latest + 1;
      this.store.updatePolicy(policy);
      if (this.snapshotPolicy(policy, actor, summary)) return;
      policy.version += 1;
    }
    throw new ServiceError(409, "The policy changed while saving. Try again.");
  }

  private snapshotPolicy(policy: StoredPolicy, actor: string, summary: string): boolean {
    const id = versionRecordId(policy.tenantId, policy.id, policy.version);
    if (this.store.listRecords(policy.tenantId, POLICY_VERSION_KIND).some((row) => row.id === id)) return false;
    const row: PolicyVersionRecord = {
      id,
      tenantId: policy.tenantId,
      policyId: policy.id,
      version: policy.version,
      actor,
      changeSummary: summary,
      createdAt: nowIso(),
      snapshot: structuredClone(policy),
    };
    this.store.putRecord({ id, tenantId: policy.tenantId, kind: POLICY_VERSION_KIND, json: row });
    return true;
  }

  private ensurePolicyVersion(policy: StoredPolicy) {
    if (this.policyVersions(policy.tenantId, policy.id).length) return;
    this.snapshotPolicy({ ...policy, version: policy.version || 1 }, "system", "Initial policy snapshot");
  }

  private policyVersions(tenantId: string, policyId: string): PolicyVersionRecord[] {
    return this.store.listRecords(tenantId, POLICY_VERSION_KIND)
      .map((row) => row.json as PolicyVersionRecord)
      .filter((row) => row.policyId === policyId)
      .sort((a, b) => b.version - a.version);
  }

  private policyVersion(tenantId: string, policyId: string, version: number): PolicyVersionRecord | undefined {
    return this.policyVersions(tenantId, policyId).find((row) => row.version === version);
  }

  private notifyChannels(tenantId: string): NotifyChannel[] {
    return this.store.listRecords(tenantId, NOTIFY_CHANNEL_KIND).map((row) => row.json as NotifyChannel);
  }

  private emitNotify(tenantId: string, event: NotifyEvent, summary: string, data: Record<string, unknown>) {
    const channels = this.notifyChannels(tenantId).filter((channel) => channel.enabled && channel.events.includes(event));
    if (!channels.length) return;
    const payload: NotifyPayload = { event, tenantId, occurredAt: nowIso(), summary, data };
    void Promise.all(channels.map(async (channel) => {
      const result = await deliverChannel(channel, payload, notifyTransport || { fetch });
      this.recordDelivery(tenantId, channel.id, event, result);
    })).catch(() => undefined);
  }

  private recordDelivery(tenantId: string, channelId: string, eventType: string, result: { statusCode: number; latencyMs: number; error: string }) {
    const row = {
      id: newId("ndl"),
      tenantId,
      channelId,
      eventType,
      statusCode: result.statusCode,
      latencyMs: result.latencyMs,
      error: result.error,
      createdAt: nowIso(),
    };
    this.store.putRecord({ id: row.id, tenantId, kind: NOTIFY_DELIVERY_KIND, json: row });
  }

  addDeviceToPolicy(tenantId: string, policyId: string, input: { vendorId?: string; productId?: string; serial?: string; className?: string; name?: string; action?: string }, actor: Actor) {
    this.assertNotAuditor(actor);
    this.requirePermission(tenantId, actor, "policy:write", this.scopeTargetForPolicy(tenantId, policyId));
    const policy = this.ownedPolicy(tenantId, policyId);
    const action = input.action === "block" ? "block" : input.action === "read_only" || input.action === "read" ? "read_only" : "allow";
    const className = clip(input.className || "", 32).toLowerCase();
    const vendorId = clip(input.vendorId || "", 8);
    const productId = clip(input.productId || "", 8);
    const serial = clip(input.serial || "", 128);
    const name = clip(input.name || "USB device", 120);
    const document = completePolicy(policy.document);
    if ((className === "storage" || className === "volume") && serial) {
      const access = action === "block" ? "deny" : action === "read_only" ? "read" : "allow";
      return this.addException(tenantId, policyId, { kind: "device", access, vendorId, productId, serial, reason: `${name} added from USB devices`, owner: actor.label }, actor);
    }
    const rule = {
      id: newId("rule"),
      action: action === "block" ? "block" as const : "allow" as const,
      vendorId, productId, serial, class: className, comment: name,
      readOnly: action === "read_only",
    };
    if (document.usb.rules.some((existing) => ruleCovers(existing, rule) && existing.action === rule.action && Boolean(existing.readOnly) === Boolean(rule.readOnly))) {
      return { policy, already: true };
    }
    document.usb.rules = [...document.usb.rules, rule];
    const saved = this.savePolicy(tenantId, policyId, { document }, actor);
    return { policy: saved, already: false };
  }

  eventRetention(tenantId: string) {
    const tenant = this.requireTenant(tenantId);
    return { days: retentionDays(tenant.eventRetentionDays), min: 7, max: 3650 };
  }

  saveEventRetention(tenantId: string, days: number, actor: Actor) {
    this.assertNotAuditor(actor);
    if (actor.role && actor.role !== "admin") throw new ServiceError(403, "Only an administrator can change event retention.");
    const tenant = this.requireTenant(tenantId);
    tenant.eventRetentionDays = clampRetention(days);
    this.store.updateTenant(tenant);
    this.audit(tenantId, "", "settings.retention", "allow", actor.label, `Raw event retention set to ${tenant.eventRetentionDays} days`, {}, deviceBlank());
    return this.eventRetention(tenantId);
  }

  private lastPruneAt = new Map<string, number>();

  private maybePrune(tenantId: string) {
    const last = this.lastPruneAt.get(tenantId) || 0;
    if (Date.now() - last < 3600_000) return;
    this.lastPruneAt.set(tenantId, Date.now());
    try { this.pruneEvents(tenantId); } catch { /* retention is best-effort during reads */ }
  }

  pruneEvents(tenantId: string, actor?: Actor) {
    if (actor) {
      this.assertNotAuditor(actor);
      if (actor.role && actor.role !== "admin") throw new ServiceError(403, "Only an administrator can prune events.");
    }
    this.requireTenant(tenantId);
    this.ensureRollups(tenantId);
    const days = this.eventRetention(tenantId).days;
    const cutoff = new Date(Date.now() - days * 86400000).toISOString();
    let deleted = 0;
    for (let i = 0; i < 20; i++) {
      const batch = this.store.deleteEventsBefore(tenantId, cutoff, 200);
      if (batch.deleted === 0) break;
      deleted += batch.deleted;
      const checkpoint = { tenantId, lastSeq: batch.lastSeq, lastHash: batch.lastHash, prunedAt: nowIso() };
      this.store.putChainCheckpoint({ ...checkpoint, signature: signCheckpoint(checkpoint) });
    }
    resetChainCache(this.store);
    if (deleted > 0) {
      this.audit(tenantId, "", "events.pruned", "allow", actor?.label || "system", `Pruned ${deleted} raw events older than ${days} days`, {}, deviceBlank());
    }
    return { deleted, retentionDays: days };
  }

  private findCoalesce(endpoint: Endpoint, candidate: { tenantId: string; endpointId: string; type: string; decision: string; vendorId: string; productId: string; serial: string; deviceName: string; ruleId: string; detail: string }, windowSec: number) {
    const key = coalesceKey(candidate);
    const now = Date.now();
    return this.store.recentEndpointEvents(endpoint.tenantId, endpoint.id, 40).find((event) => canCoalesce(event.type) && coalesceKey(event) === key && withinWindow(event, now, windowSec));
  }

  private endpointBurstExceeded(endpoint: Endpoint, maxPerMin: number): boolean {
    const cutoff = Date.now() - 60_000;
    const recent = this.store.recentEndpointEvents(endpoint.tenantId, endpoint.id, maxPerMin + 20);
    return recent.filter((event) => Date.parse(event.recordedAt) >= cutoff && !criticalSecurityEvent(event.type)).length >= maxPerMin;
  }

  private noteThrottle(endpoint: Endpoint) {
    const cutoff = Date.now() - 60_000;
    const already = this.store.recentEndpointEvents(endpoint.tenantId, endpoint.id, 20).some((event) => event.type === "agent.events.throttled" && Date.parse(event.recordedAt) >= cutoff);
    if (already) return;
    const stored = this.audit(endpoint.tenantId, endpoint.id, "agent.events.throttled", "audit", endpoint.hostname, "Event ingest was throttled for this computer.", {}, deviceBlank());
    this.bumpRollup(stored, 1);
  }

  private bumpRollup(event: StoredEvent, count: number) {
    this.store.upsertRollup({
      tenantId: event.tenantId,
      day: dayOf(event.recordedAt),
      endpointId: event.endpointId || "",
      actor: event.actor || "",
      eventType: event.type,
      decision: event.decision || "",
      count,
    });
  }

  private ensureRollups(tenantId: string) {
    if (this.store.rollupCount(tenantId) > 0) return;
    for (const event of this.store.listEvents(tenantId)) this.bumpRollup(event, Math.max(1, event.repeatCount || 1));
  }

  private executiveFromRollups(tenantId: string, range: string, now: number, names: Map<string, string>, liveIds: Set<string>) {
    this.ensureRollups(tenantId);
    const days = range === "24h" ? 1 : range === "7d" ? 7 : range === "90d" ? 90 : 30;
    const fromDay = new Date(now - (days - 1) * 86400000).toISOString().slice(0, 10);
    const toDay = new Date(now).toISOString().slice(0, 10);
    const rollups = this.store.listRollups(tenantId, fromDay, toDay);
    if (rollups.length === 0) {
      return {
        events: this.executiveEvents(tenantId, range, now).filter((event) => !event.endpointId || liveIds.has(event.endpointId)).map((event) => ({
          ...event,
          actor: peopleLabel(event.actor, names.get(event.endpointId || "") || ""),
        })),
      };
    }
    const byDay = new Map<string, number>();
    for (let day = 0; day < days; day++) {
      byDay.set(new Date(now - (days - 1 - day) * 86400000).toISOString().slice(0, 10), 0);
    }
    const users = new Map<string, number>();
    const computers = new Map<string, number>();
    for (const row of rollups) {
      if (row.endpointId && !liveIds.has(row.endpointId) && row.endpointId !== "") continue;
      const blocked = row.eventType === "device.blocked" || (row.decision === "block" && row.eventType.startsWith("device."));
      if (!blocked) continue;
      if (byDay.has(row.day)) byDay.set(row.day, (byDay.get(row.day) || 0) + row.count);
      const hostname = names.get(row.endpointId) || "";
      const person = peopleLabel(row.actor, hostname);
      users.set(person, (users.get(person) || 0) + row.count);
      const computer = hostname || row.endpointId || "unknown";
      computers.set(computer, (computers.get(computer) || 0) + row.count);
    }
    const rank = (map: Map<string, number>) => [...map.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key)).slice(0, 10);
    return {
      events: [] as { type: string; decision: string; actor: string; endpointId?: string; recordedAt: string }[],
      blockedByDay: [...byDay.entries()].map(([day, count]) => ({ day, count })),
      topUsers: rank(users),
      topEndpoints: rank(computers),
    };
  }
}

const unlockFailures = new Map<string, number[]>();

function unlockLimited(endpointId: string): boolean {
  const now = Date.now();
  const recent = (unlockFailures.get(endpointId) || []).filter((at) => now - at < 10 * 60_000);
  unlockFailures.set(endpointId, recent);
  return recent.length >= 5;
}

const usedNonces = new Map<string, Set<string>>();

function rememberNonce(endpointId: string, nonce: string): boolean {
  if (!nonce) return false;
  const seen = usedNonces.get(endpointId) || new Set<string>();
  if (seen.has(nonce)) return false;
  seen.add(nonce);
  if (seen.size > 200) {
    const oldest = seen.values().next().value;
    if (oldest) seen.delete(oldest);
  }
  usedNonces.set(endpointId, seen);
  return true;
}

function noteUnlockFailure(endpointId: string) {
  const recent = unlockFailures.get(endpointId) || [];
  recent.push(Date.now());
  unlockFailures.set(endpointId, recent);
}

function norm(value: string): string {
  const parsed = canonicalId(value);
  return parsed.ok ? parsed.id : clip(value, 8).toLowerCase();
}

function criticalSecurityEvent(type: string): boolean {
  return type === "device.blocked" || type.startsWith("jit.") || type.startsWith("agent.update.") || type.startsWith("endpoint.");
}

function deviceBlank() {
  return { vendorId: "", productId: "", serial: "", class: "", name: "" };
}

function exceptionDevice(item: AccessException) {
  return { vendorId: item.vendorId, productId: item.productId, serial: item.serial, class: item.kind, name: item.upn || item.hostname || item.serial };
}

function grantDevice(grant: Grant) {
  return { vendorId: grant.vendorId, productId: grant.productId, serial: grant.serial, class: grant.className, name: grant.deviceName };
}

function actorIds(actor: Actor): Set<string> {
  const values = [actor.email || "", actor.upn || "", actor.memberId || "", actor.sid || ""];
  return new Set(values.map((value) => value.trim().toLowerCase()).filter(Boolean));
}

function sameHash(stored: string | undefined, hash: string): boolean {
  if (!stored || stored.length !== hash.length) return false;
  return timingSafeEqual(Buffer.from(stored), Buffer.from(hash));
}

function directoryMode(stage: "preview" | "production", entraTenantId: string, adBaseDn: string, bind?: AdBind): GraphMode {
  if (graphMode(stage, entraTenantId) === "live" || adMode(stage, adBaseDn, bind) === "live") return "live";
  return "sample";
}

function countsOf(snapshot: DirectorySnapshot) {
  return { groups: (snapshot.groups || []).length, users: (snapshot.users || []).length, devices: (snapshot.intuneDevices || []).length };
}

function publicTenant(tenant: Tenant) {
  return { id: tenant.id, name: tenant.name, entraTenantId: tenant.entraTenantId, adBaseDn: tenant.adBaseDn || "", setupDismissed: tenant.setupDismissed };
}

export function publicEvent(event: StoredEvent) {
  return {
    seq: event.seq, recordedAt: event.recordedAt, observedAt: event.observedAt, endpointId: event.endpointId,
    type: event.type, decision: event.decision, ruleId: event.ruleId, detail: event.detail, actor: event.actor,
    vendorId: event.vendorId, productId: event.productId, serial: event.serial, class: event.class,
    deviceName: event.deviceName, grantId: event.grantId, source: event.source, prevHash: event.prevHash, hash: event.hash,
    policyId: event.policyId || "", policyName: event.policyName || "", ruleName: event.ruleName || "",
    repeatCount: event.repeatCount || 1, lastObservedAt: event.lastObservedAt || event.observedAt,
  };
}

export function publicGrant(grant: Grant) {
  const { approvalTokenHash: _hash, ...rest } = grant;
  return { ...rest, code: "" };
}

export type IncomingEvent = {
  clientEventId?: string;
  observedAt?: string;
  type?: string;
  decision?: string;
  ruleId?: string;
  ruleName?: string;
  policyId?: string;
  policyName?: string;
  detail?: string;
  device?: Device;
};

function samePeripheral(rule: { vendorId?: string; productId?: string; serial?: string; class?: string }, device: { vendorId: string; productId: string; serial: string; className: string }): boolean {
  return (rule.vendorId || "").toLowerCase() === device.vendorId.toLowerCase()
    && (rule.productId || "").toLowerCase() === device.productId.toLowerCase()
    && (rule.serial || "") === device.serial
    && (rule.class || "").toLowerCase() === device.className.toLowerCase();
}

function isAssignedOnlyQuickPolicy(policy: StoredPolicy, name: string, access: "block" | "write"): boolean {
  if (policy.archived || policy.name !== name) return false;
  const document = policy.document;
  return document.scope?.kind === "groups"
    && Array.isArray(document.scope.groupIds)
    && document.scope.groupIds.length === 1
    && document.scope.groupIds[0] === ASSIGNED_ONLY_GROUP
    && document.storage?.defaultAccess === access;
}

export function accessList(store: Store, tenantId: string) {
  const service = new Service(store);
  service.events(tenantId);
  const names = new Map(store.listEndpoints(tenantId).map((row) => [row.id, row.hostname]));
  return store.listGrants(tenantId).map((grant) => ({ ...publicGrant(grant), hostname: names.get(grant.endpointId) || "Unknown computer" })).sort((a, b) => b.requestedAt.localeCompare(a.requestedAt));
}
