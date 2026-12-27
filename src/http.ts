import { allowAllTenantUsers, resolveViewer, roleAllows, sameOriginWrite, type Viewer } from "./auth.js";
import { type EffectiveAccess, type Permission, type ScopeTarget } from "./rbac.js";
import { authLimiter, bodyLimit, enrollLimiter, unlockLimiter, type Limiter } from "./limit.js";
import { publicKey } from "./signing.js";
import { signCsr } from "./certs.js";
import { eventsCsv } from "./csv.js";
import { entraConfigured, finishLogin, sessionValue, startLogin } from "./oidc.js";
import { buildAdminConsentUrl, parseConsentCallback, readConsentState } from "./entra-consent.js";
import { SETUP_DOWNLOAD_TTL_MS, parseSetupPayload, setupBinaryCandidates, stampSetupBinary } from "./setup-payload.js";
import { existsSync, readFileSync } from "node:fs";
import { evidenceLines } from "./evidence.js";
import { renderPdf } from "./pdf.js";
import { loadProduct } from "./product.js";
import { accessList, Service, ServiceError, type Actor } from "./service.js";
import { readCookie, setCookie } from "./session.js";
import { storeFor, storeMode, type Store } from "./store.js";
import type { DlpSettings, PolicyDocument } from "./types.js";
import { dlpCsv, unusedCsv, unusedJson, windowDays } from "./wave2.js";
import { safeFileName } from "./signatures.js";
import { agentUpdatePath } from "./updates.js";
import { scimList, scimResourceTypes, scimSchemas, serviceProviderConfig } from "./scim.js";
import { verifyDeviceSignature } from "./device-key.js";
import { hmacSecret, patchMaxBytes, verifyCdnDownload } from "./patch-storage.js";

export type HandleOptions = {
  clientCertFingerprint?: string;
  clientIp?: string;
  mtls?: boolean;
  limiters?: { enroll?: Limiter; auth?: Limiter; unlock?: Limiter };
};

const product = loadProduct();

export async function handle(request: Request, options: HandleOptions = {}): Promise<Response> {
  const url = new URL(request.url);
  try {
    if (url.pathname === "/api/scim/v2" || url.pathname.startsWith("/api/scim/v2/")) {
      return await scimApi(request, url);
    }
    if (request.method === "GET" && (url.pathname.startsWith("/api/v1/patches/cdn/") || url.pathname.startsWith("/api/v1/patches/download/"))) {
      const prefix = url.pathname.startsWith("/api/v1/patches/download/") ? "/api/v1/patches/download/" : "/api/v1/patches/cdn/";
      const storedName = decodeURIComponent(url.pathname.slice(prefix.length));
      const secret = hmacSecret();
      const sha256 = url.searchParams.get("sha256") || "";
      const ok = verifyCdnDownload({
        storedName,
        sha256,
        expiresAt: Number(url.searchParams.get("exp") || 0),
        sig: url.searchParams.get("sig") || "",
        secret,
      });
      if (!ok) return json({ error: "That download link is not valid." }, 403);
      const store = await storeFor(deploymentStage());
      const service = new Service(store);
      return service.streamPatchDownload(storedName, sha256, request.headers.get("range"));
    }
    if (url.pathname === "/api/health") {
      const stage = deploymentStage();
      const mode = storeMode(stage);
      try {
        if (mode === "postgres") (await storeFor(stage)).ping();
        return json({ ok: true, product: product.name, version: product.version, store: mode });
      } catch (error) {
        const detail = error instanceof Error ? error.message : "database";
        console.error(detail.replace(/postgres(?:ql)?:\/\/[^@\s]+@/gi, "postgres://***@"));
        return json({ ok: false, error: "database" }, 503);
      }
    }
    if (url.pathname === "/api/v1/auth/entra/start" && request.method === "GET") {
      if (!admit(options, "auth", options.clientIp || "local")) return fail(request, 429, "Too many sign-in attempts. Wait a minute and try again.");
      try {
        const started = startLogin();
        const headers = new Headers({ location: started.url, "cache-control": "private, no-store" });
        headers.append("set-cookie", setCookie("usbc_oidc", `${started.state}.${started.nonce}`, request, 600));
        return new Response(null, { status: 302, headers });
      } catch (error) {
        const message = error instanceof Error ? error.message : "Microsoft sign-in is not configured.";
        return fail(request, 400, message);
      }
    }
    if (url.pathname === "/api/v1/auth/entra/callback" && request.method === "GET") {
      if (!admit(options, "auth", options.clientIp || "local")) return json({ error: "Too many sign-in attempts. Wait a minute and try again." }, 429);
      const cookie = readCookie(request.headers.get("cookie"), "usbc_oidc");
      const dot = cookie.indexOf(".");
      const session = await finishLogin(url.searchParams.get("code") || "", url.searchParams.get("state") || "", dot > 0 ? cookie.slice(0, dot) : "", dot > 0 ? cookie.slice(dot + 1) : "");
      try {
        new Service(await storeFor(deploymentStage())).noteSignIn(session.email);
      } catch {
        // The sign-in still completes when the audit row cannot be written.
      }
      const headers = new Headers({ location: "/", "cache-control": "private, no-store" });
      headers.append("set-cookie", setCookie("usbc_session", sessionValue(session), request, 12 * 3600));
      headers.append("set-cookie", setCookie("usbc_oidc", "", request, 0));
      return new Response(null, { status: 303, headers });
    }
    if ((url.pathname === "/api/v1/directory/entra/consent" || url.pathname === "/api/v1/auth/entra/consent") && request.method === "GET") {
      const viewer = await resolveViewer(request);
      if ("error" in viewer) return json({ error: viewer.error, entraLogin: viewer.entraLogin }, viewer.status);
      requireRole(viewer, "admin");
      if (viewer.role !== "admin" && viewer.mode === "entra") return json({ error: "Only an administrator can connect Microsoft Entra." }, 403);
      const store = await storeFor(viewer.stage);
      const tenantId = organizationFor(store, viewer, tenantOf(request, url));
      const tenant = store.getTenant(tenantId);
      if (!tenant) return json({ error: "That organization was not found." }, 404);
      try {
        const started = buildAdminConsentUrl({ orgTenantId: tenant.entraTenantId, orgId: tenant.id, memberId: viewer.memberId, request });
        const headers = new Headers({ location: started.url, "cache-control": "private, no-store" });
        headers.append("set-cookie", setCookie("usbc_entra_consent", started.state, request, 600));
        return new Response(null, { status: 302, headers });
      } catch (error) {
        const message = error instanceof Error ? error.message : "Microsoft Entra is not configured.";
        return new Response(null, { status: 303, headers: { location: `/connectors?consent=error&detail=${encodeURIComponent(message)}`, "cache-control": "private, no-store" } });
      }
    }
    if (url.pathname === "/api/v1/auth/entra/consent/callback" && request.method === "GET") {
      const viewer = await resolveViewer(request);
      if ("error" in viewer) return json({ error: viewer.error, entraLogin: viewer.entraLogin }, viewer.status);
      requireRole(viewer, "admin");
      const fail = (detail: string) => new Response(null, { status: 303, headers: { location: `/connectors?consent=error&detail=${encodeURIComponent(detail)}`, "cache-control": "private, no-store" } });
      try {
        const parsed = parseConsentCallback(url.searchParams);
        const cookie = readCookie(request.headers.get("cookie"), "usbc_entra_consent");
        if (!parsed.state || parsed.state !== cookie) return fail("The consent request did not match this admin session.");
        const state = readConsentState(parsed.state, viewer.memberId);
        if (!parsed.ok) return fail(parsed.error);
        const store = await storeFor(viewer.stage);
        const service = new Service(store);
        service.applyEntraConsent(state.orgId, parsed.tenant, toActor(viewer));
        let synced = false;
        try {
          await service.sync(state.orgId, viewer.stage, toActor(viewer));
          synced = true;
        } catch {
          synced = false;
        }
        try {
          await service.syncPurview(state.orgId, viewer.stage, toActor(viewer));
        } catch {
          // Directory consent still succeeds when Purview labels cannot be read yet.
        }
        const headers = new Headers({ location: `/connectors?consent=ok&synced=${synced ? "1" : "0"}`, "cache-control": "private, no-store" });
        headers.append("set-cookie", setCookie("usbc_entra_consent", "", request, 0));
        return new Response(null, { status: 303, headers });
      } catch (error) {
        return fail(error instanceof Error ? error.message : "Microsoft Entra consent did not complete.");
      }
    }
    if (url.pathname === "/api/v1/approvals/callback" && request.method === "POST") {
      const viewer = await resolveViewer(request);
      if ("error" in viewer) return json({ error: viewer.error, entraLogin: viewer.entraLogin }, viewer.status);
      if (!sameOriginWrite(request)) return json({ error: "This action was refused." }, 403);
      requireNotAuditor(viewer);
      const store = await storeFor(viewer.stage);
      const body = await readJson(request);
      const result = await new Service(store).approvalCallback(String(body.token || ""), body.action === "deny" ? "deny" : "approve", String(body.comment || ""), toActor(viewer));
      return json(result);
    }
    if (agentGatewayPath(url.pathname)) {
      return await agent(request, url, options);
    }
    return await consoleApi(request, url);
  } catch (error) {
    const status = error instanceof ServiceError ? error.status : error instanceof Error && error.name === "ServiceError" && "status" in error ? Number((error as { status: number }).status) : 0;
    if (status >= 400 && status < 600 && error instanceof Error) return fail(request, status, error.message);
    const message = error instanceof Error ? error.message : "Something went wrong.";
    return fail(request, 400, message);
  }
}

async function consoleApi(request: Request, url: URL): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD" && !sameOriginWrite(request)) {
    return fail(request, 403, "This action was refused.");
  }
  const viewer = await resolveViewer(request);
  if ("error" in viewer) return fail(request, viewer.status, viewer.error, { entraLogin: viewer.entraLogin });
  const store = await storeFor(viewer.stage);
  const service = new Service(store);
  const actor = toActor(viewer);
  const tenantIdFor = (requested = "") => organizationFor(store, viewer, requested);
  if (url.pathname === "/api/v1/auth/entra/logout" && request.method === "POST") {
    const headers = new Headers({ location: "/", "cache-control": "private, no-store" });
    headers.append("set-cookie", setCookie("usbc_session", "", request, 0));
    return new Response(null, { status: 303, headers });
  }
  let access: EffectiveAccess | undefined;
  try {
    const tenantId = tenantIdFor(tenantOf(request, url));
    access = service.accessFor(tenantId, actor);
    actor.role = access.role as Actor["role"];
  } catch {
    access = undefined;
  }
  requireRequesterConsole(viewer, request.method, url.pathname, access);
  if (url.pathname.startsWith("/api/v1/av/signatures")) return signatureApi(request, url, viewer, service, actor, tenantIdFor, access);
  if (url.pathname.startsWith("/api/v1/patches")) return patchApi(request, url, viewer, service, actor, tenantIdFor, access);
  if (request.method === "GET" && url.pathname === "/api/v1/setup/download") {
    return json({ error: "Download a tokenized setup package with POST." }, 405);
  }
  if (request.method === "GET" && url.pathname === "/api/v1/tokens") {
    requireRole(viewer, "admin", access);
    return json({ tokens: service.listTokens(tenantIdFor(tenantOf(request, url))) });
  }
  if (request.method === "POST" && url.pathname === "/api/v1/setup/download") {
    if (!sameOriginWrite(request)) return fail(request, 403, "This action was refused.");
    if (!(access?.bootstrapAdmin || access?.role === "admin" || viewer.role === "admin")) return fail(request, 403, "Only an administrator can download a tokenized setup package.");
    const body = await readBody(request);
    const tenantId = tenantIdFor(String(body.tenantId || tenantOf(request, url)));
    const binary = setupBinaryCandidates().find((path) => existsSync(path));
    if (!binary) return fail(request, 404, "Windows setup package has not yet been built on this server.");
    const base = readFileSync(binary);
    if (base.length < 64 || base[0] !== 0x4d || base[1] !== 0x5a) return fail(request, 500, "The setup package on this server is not a Windows executable.");
    const created = service.createToken(tenantId, "Setup download", SETUP_DOWNLOAD_TTL_MS, actor);
    const gatewayHost = (process.env.USBC_GATEWAY_HOST || "").trim();
    const proto = request.headers.get("x-forwarded-proto") || new URL(request.url).protocol.replace(":", "") || "https";
    const host = request.headers.get("x-forwarded-host") || request.headers.get("host") || "";
    const stamped = stampSetupBinary(base, {
      v: 1,
      token: created.token,
      expiresAt: created.expiresAt,
      gateway: gatewayHost ? `https://${gatewayHost}:8444` : undefined,
      console: host ? `${proto}://${host}` : undefined,
    });
    if (!parseSetupPayload(stamped)?.token) return fail(request, 500, "The setup package could not be prepared.");
    return file(stamped, "application/vnd.microsoft.portable-executable", "PortCrest-Setup.exe");
  }
  if (request.method === "GET" && url.pathname === "/api/v1/evidence.csv") {
    requirePermission(service, tenantIdFor(tenantOf(request, url)), actor, "audit:read");
    const pack = service.evidence(tenantIdFor(tenantOf(request, url)));
    return file(eventsCsv(pack.events), "text/csv; charset=utf-8", "usb-control-evidence.csv");
  }
  if (request.method === "GET" && url.pathname === "/api/v1/evidence.pdf") {
    requirePermission(service, tenantIdFor(tenantOf(request, url)), actor, "audit:read");
    const pack = service.evidence(tenantIdFor(tenantOf(request, url)));
    const lines = [
      pack.tenant,
      `Generated ${pack.generatedAt}`,
      pack.chain.intact ? `Log check passed (${pack.chain.checked} rows).` : `Log check failed at row ${pack.chain.brokenAt}: ${pack.chain.reason}`,
      "",
      ...pack.events.map((event) => `${event.seq}  ${event.recordedAt}  ${event.type}  ${event.decision}  ${event.deviceName}  ${event.detail}`),
    ];
    return file(renderPdf(`${product.name} evidence`, lines), "application/pdf", "usb-control-evidence.pdf");
  }
  if (request.method === "GET" && (url.pathname === "/api/v1/evidence/pack.json" || url.pathname === "/api/v1/evidence/pack.pdf")) {
    requireRole(viewer, "approver", access);
    const pack = service.evidencePack(tenantIdFor(tenantOf(request, url)), url.searchParams.get("from") || "", url.searchParams.get("to") || "");
    if (url.pathname.endsWith(".json")) return json(pack);
    return file(renderPdf(`${product.name} evidence pack`, evidenceLines(pack)), "application/pdf", "usb-control-evidence-pack.pdf");
  }
  if (request.method === "GET" && url.pathname === "/api/v1/siem/status") {
    requireRole(viewer, "admin", access);
    return json(service.siemStatus(tenantIdFor(tenantOf(request, url))));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/connectors") {
    if ((access?.role || viewer.role) === "requester" || (access?.role || viewer.role) === "manager") throw new ServiceError(403, "Your account does not have the USB Control role for this action.");
    const payload = service.connectorsView(tenantIdFor(tenantOf(request, url)), viewer.stage);
    const text = JSON.stringify(payload).toLowerCase();
    if (text.includes("ad_bind_password") || /"password"\s*:/.test(JSON.stringify(payload))) {
      return json({ error: "Connector status could not be returned." }, 500);
    }
    return json(payload);
  }
  if (request.method === "GET" && url.pathname === "/api/v1/reports/coverage") {
    requireRole(viewer, "approver", access);
    return json(service.coverageView(tenantIdFor(tenantOf(request, url))));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/reports/coverage.csv") {
    requireRole(viewer, "approver", access);
    return file(service.coverageCsv(tenantIdFor(tenantOf(request, url))), "text/csv; charset=utf-8", "portcrest-coverage.csv");
  }
  if (request.method === "GET" && url.pathname === "/api/v1/reports/device-types") {
    requireRole(viewer, "approver", access);
    return json(service.deviceTypeView(tenantIdFor(tenantOf(request, url)), url.searchParams.get("class") || ""));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/reports/device-types.csv") {
    requireRole(viewer, "approver", access);
    return file(service.deviceTypeCsv(tenantIdFor(tenantOf(request, url)), url.searchParams.get("class") || ""), "text/csv; charset=utf-8", "portcrest-device-types.csv");
  }
  if (request.method === "GET" && url.pathname === "/api/v1/reports/compliance.json") {
    requireRole(viewer, "approver", access);
    const tenantId = tenantIdFor(tenantOf(request, url));
    return json({ coverage: service.coverageView(tenantId), operations: service.operationsDashboard(tenantId), devices: service.deviceTypeView(tenantId) });
  }
  if (request.method === "GET" && url.pathname === "/api/v1/settings/sso") {
    requireRole(viewer, "admin", access);
    return json(service.publicSso(tenantIdFor(tenantOf(request, url)), requestOrigin(request)));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/settings/pin") {
    requireRole(viewer, "admin", access);
    return json(service.pinState(tenantIdFor(tenantOf(request, url)), url.searchParams.get("endpointId") || ""));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/forensics") {
    requireRole(viewer, "approver", access);
    return json({ records: service.forensicsView(tenantIdFor(tenantOf(request, url))) });
  }
  if (request.method === "GET" && url.pathname === "/api/v1/forensics.csv") {
    requireRole(viewer, "approver", access);
    return file(service.forensicsCsv(tenantIdFor(tenantOf(request, url))), "text/csv; charset=utf-8", "portcrest-forensics.csv");
  }
  if (request.method === "GET" && url.pathname === "/api/v1/investigations") {
    requirePermission(service, tenantIdFor(tenantOf(request, url)), actor, "audit:read");
    const types = (url.searchParams.get("types") || "").split(",").map((item) => item.trim()).filter(Boolean);
    const page = service.investigations(tenantIdFor(tenantOf(request, url)), {
      includeHidden: url.searchParams.get("archived") === "1" || Boolean(url.searchParams.get("endpoint")),
      user: url.searchParams.get("user") || "",
      device: url.searchParams.get("device") || "",
      endpoint: url.searchParams.get("endpoint") || "",
      from: url.searchParams.get("from") || "",
      to: url.searchParams.get("to") || "",
      types,
      q: url.searchParams.get("q") || "",
      cursor: url.searchParams.get("cursor") || "",
      limit: Number(url.searchParams.get("limit") || 50),
    });
    if (url.searchParams.get("format") === "csv") return file(page.csv, "text/csv; charset=utf-8", "usb-control-investigation.csv");
    return json(page);
  }
  if (request.method === "GET" && url.pathname === "/api/v1/executive/summary") {
    requireRole(viewer, "admin", access);
    return json(service.executive(tenantIdFor(tenantOf(request, url)), url.searchParams.get("range") || "30d"));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/policies/versions") {
    const tenantId = tenantIdFor(tenantOf(request, url));
    requirePermission(service, tenantId, actor, "policy:read");
    return json({ versions: service.listPolicyVersions(tenantId, url.searchParams.get("policyId") || "") });
  }
  if (request.method === "GET" && url.pathname === "/api/v1/policies/diff") {
    const tenantId = tenantIdFor(tenantOf(request, url));
    requirePermission(service, tenantId, actor, "policy:read");
    return json(service.comparePolicyVersions(tenantId, url.searchParams.get("policyId") || "", Number(url.searchParams.get("fromVersion") || 0), Number(url.searchParams.get("toVersion") || 0)));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/rbac/assignments") {
    const tenantId = tenantIdFor(tenantOf(request, url));
    requirePermission(service, tenantId, actor, "rbac:manage");
    return json(service.listRoleAssignments(tenantId));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/users") {
    const tenantId = tenantIdFor(tenantOf(request, url));
    requirePermission(service, tenantId, actor, "rbac:manage");
    return json(service.listConsoleUsers(tenantId, actor));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/rbac/me") {
    const tenantId = tenantIdFor(tenantOf(request, url));
    return json(service.accessFor(tenantId, actor));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/notifications/channels") {
    const tenantId = tenantIdFor(tenantOf(request, url));
    requirePermission(service, tenantId, actor, "webhooks:manage");
    return json({ channels: service.listNotifyChannels(tenantId), deliveries: service.listNotifyDeliveries(tenantId) });
  }
  if (request.method === "GET" && url.pathname === "/api/v1/approvals/mine") {
    return json(service.approvalsMine(tenantIdFor(tenantOf(request, url)), actor));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/my-access") {
    return json(service.myAccess(tenantIdFor(tenantOf(request, url)), actor));
  }
  if (request.method === "GET" && ["/api/v1/scans", "/api/v1/insights", "/api/v1/dlp", "/api/v1/purview/labels", "/api/v1/onboarding/preview", "/api/v1/insights/unused.csv", "/api/v1/insights/unused.json", "/api/v1/dlp/events.csv"].includes(url.pathname)) {
    const packTenant = tenantIdFor(tenantOf(request, url));
    requirePermission(service, packTenant, actor, "audit:read");
    if (url.pathname === "/api/v1/insights/unused.csv" || url.pathname === "/api/v1/insights/unused.json") {
      const view = service.insightView(packTenant, windowDays(url.searchParams.get("window")));
      if (url.pathname.endsWith(".json")) return file(unusedJson(view.unused), "application/json; charset=utf-8", "usb-control-unused.json");
      return file(unusedCsv(view.unused), "text/csv; charset=utf-8", "usb-control-unused.csv");
    }
    if (url.pathname === "/api/v1/dlp/events.csv") return file(dlpCsv(service.dlpView(packTenant).events), "text/csv; charset=utf-8", "usb-control-dlp.csv");
    if (url.pathname === "/api/v1/scans") return json(service.scanView(packTenant));
    if (url.pathname === "/api/v1/insights") return json(service.insightView(packTenant, windowDays(url.searchParams.get("window"))));
    if (url.pathname === "/api/v1/dlp") return json(service.dlpView(packTenant));
    if (url.pathname === "/api/v1/purview/labels") return json(service.purviewLabels(packTenant));
    const wizard = url.searchParams.get("wizard") || "entra";
    if (wizard === "ad") return json(service.onboardingAd(packTenant, { url: url.searchParams.get("url") || "", baseDn: url.searchParams.get("baseDn") || "" }));
    if (wizard === "users") return json(service.onboardingUsers(packTenant, { source: url.searchParams.get("source") || "", upn: url.searchParams.get("upn") || "", policyId: url.searchParams.get("policyId") || "" }));
    return json(service.onboardingEntra(packTenant));
  }
  if (request.method === "GET" && (url.pathname === "/api/v1/reports.csv" || url.pathname === "/api/v1/reports.pdf" || url.pathname === "/api/v1/usage.csv" || url.pathname === "/api/v1/review.csv")) {
    const packTenant = tenantIdFor(tenantOf(request, url));
    requirePermission(service, packTenant, actor, "audit:read");
    const range = { from: url.searchParams.get("from") || "", to: url.searchParams.get("to") || "" };
    if (url.pathname === "/api/v1/reports.csv") return file(service.dashboard(packTenant, range).csv, "text/csv; charset=utf-8", "usb-control-report.csv");
    if (url.pathname === "/api/v1/reports.pdf") {
      const summary = service.dashboard(packTenant, range).summary;
      const lines = [
        `Blocked attempts: ${summary.blockedByUser.reduce((sum, row) => sum + row.count, 0)}`,
        `Scans clean ${summary.scans.clean}, infected ${summary.scans.infected}, failed ${summary.scans.failed}`,
        `Exceptions ${summary.exceptions}, temporary access ${summary.jit}, policy changes ${summary.policyChanges}`,
        `Computers enrolled ${summary.coverage.enrolled}, online ${summary.coverage.online}, stale ${summary.coverage.stale}`,
      ];
      return file(renderPdf(`${product.name} report`, lines), "application/pdf", "usb-control-report.pdf");
    }
    if (url.pathname === "/api/v1/usage.csv") {
      const report = service.usageReport(packTenant, { from: url.searchParams.get("from") || "", to: url.searchParams.get("to") || "", user: url.searchParams.get("user") || "" });
      return file(report.csv, "text/csv; charset=utf-8", "usb-control-usage.csv");
    }
    const review = service.reviewState(packTenant);
    const lines = ["person,source,access,decision,reason,reviewer"];
    for (const campaign of review.campaigns) {
      for (const item of campaign.items) lines.push([item.person, item.source, item.access, item.decision, item.reason, item.reviewer].map(csvCell).join(","));
    }
    return file(lines.join("\n"), "text/csv; charset=utf-8", "usb-control-review.csv");
  }
  if (request.method !== "POST") return json({ error: "Not found." }, 404);
  const body = await readBody(request);
  const requestedTenant = String(body.tenantId || tenantOf(request, url) || "");
  const tenantId = url.pathname === "/api/v1/tenants" ? "" : tenantIdFor(requestedTenant);
  if (tenantId) {
    access = service.accessFor(tenantId, actor);
    actor.role = access.role as Actor["role"];
    enforceMutationPermission(service, tenantId, actor, url.pathname, scopeTargetFromBody(service, tenantId, body));
  }
  if (url.pathname === "/api/v1/onboarding/ad") requirePermission(service, tenantId, actor, "endpoints:manage");
  if (["/api/v1/tenants", "/api/v1/setup/dismiss", "/api/v1/tenants/settings", "/api/v1/tokens", "/api/v1/tokens/revoke", "/api/v1/directory/sync", "/api/v1/reviews/start", "/api/v1/siem/retry", "/api/v1/siem/test", "/api/v1/siem/destinations", "/api/v1/siem/destinations/delete", "/api/v1/insights/revoke", "/api/v1/insights/review", "/api/v1/insights/anomaly", "/api/v1/purview/sync", "/api/v1/purview/labels/custom", "/api/v1/purview/labels/custom/delete", "/api/v1/onboarding/device", "/api/v1/onboarding/users", "/api/v1/connectors/ad", "/api/v1/settings/oidc", "/api/v1/settings/saml", "/api/v1/settings/oidc/test", "/api/v1/settings/scim/token", "/api/v1/settings/scim/revoke", "/api/v1/reports/push-agent", "/api/v1/settings/pin", "/api/v1/endpoints/pin", "/api/v1/settings/retention", "/api/v1/events/prune"].includes(url.pathname)) {
    requireRole(viewer, "admin", access);
  }
  if (url.pathname === "/api/v1/breakglass/issue") requireRole(viewer, "approver", access);
  if (["/api/v1/grants/approve", "/api/v1/grants/deny", "/api/v1/grants/revoke"].includes(url.pathname)) requireNotAuditor(viewer, access);
  if (["/api/v1/grants/issue", "/api/v1/reviews/decide", "/api/v1/policy/simulate"].includes(url.pathname)) requireRole(viewer, "approver", access);
  switch (url.pathname) {
    case "/api/v1/tenants": {
      requireRole(viewer, "admin", access);
      const tenant = service.createTenant(String(body.name || ""), actor);
      return done(request, "/setup", { tenant }, { "set-cookie": setCookie("usbc_tenant", tenant.id, request, 365 * 24 * 3600) });
    }
    case "/api/v1/tenants/select": {
      const chosen = tenantIdFor(requestedTenant);
      return done(request, "/", { ok: true }, { "set-cookie": setCookie("usbc_tenant", chosen, request, 365 * 24 * 3600) });
    }
    case "/api/v1/setup/dismiss": {
      service.updateTenant(tenantId, { setupDismissed: true });
      return done(request, "/", { ok: true });
    }
    case "/api/v1/tenants/settings": {
      const tenant = service.updateTenant(tenantId, { name: body.name as string | undefined, entraTenantId: body.entraTenantId as string | undefined, adBaseDn: body.adBaseDn as string | undefined });
      const next = String(body.next || "") === "/connectors" ? "/connectors" : "/directory";
      return done(request, next, { tenant });
    }
    case "/api/v1/policies": {
      const policy = service.createPolicy(tenantId, String(body.name || "Group policy"), actor, {
        document: body.document as PolicyDocument | undefined,
        priority: body.priority !== undefined ? Number(body.priority) : undefined,
      });
      return done(request, `/policies/${encodeURIComponent(policy.id)}`, { policy });
    }
    case "/api/v1/policies/save": {
      const policy = service.savePolicy(tenantId, String(body.policyId || ""), {
        name: typeof body.name === "string" ? body.name : undefined,
        priority: body.priority !== undefined ? Number(body.priority) : undefined,
        document: body.document as PolicyDocument | undefined,
      }, actor);
      return done(request, "/policy", { policy });
    }
    case "/api/v1/policies/template": {
      const policy = service.applyTemplate(tenantId, String(body.policyId || service.baselinePolicy(tenantId).id), String(body.templateId || ""), actor);
      return done(request, `/policy?applied=${encodeURIComponent(String(body.templateId || ""))}`, { policy });
    }
    case "/api/v1/policies/add-device": {
      const added = service.addDeviceToPolicy(tenantId, String(body.policyId || ""), {
        vendorId: String(body.vendorId || ""),
        productId: String(body.productId || ""),
        serial: String(body.serial || ""),
        className: String(body.className || ""),
        name: String(body.name || ""),
        action: String(body.action || "allow"),
      }, actor);
      return done(request, "/devices?added=1", { policy: added.policy, already: added.already });
    }
    case "/api/v1/settings/retention": {
      requireRole(viewer, "admin", access);
      return json(service.saveEventRetention(tenantId, Number(body.days || body.eventRetentionDays || 90), actor));
    }
    case "/api/v1/events/prune": {
      requireRole(viewer, "admin", access);
      return json(service.pruneEvents(tenantId, actor));
    }
    case "/api/v1/policies/rules": {
      const policyId = String(body.policyId || service.baselinePolicy(tenantId).id);
      const added = service.addRule(tenantId, policyId, {
        vendorId: String(body.vendorId || ""),
        productId: String(body.productId || ""),
        serial: String(body.serial || ""),
        className: String(body.className || ""),
        comment: String(body.comment || body.name || ""),
        action: body.action === "block" ? "block" : "allow",
      }, actor);
      return done(request, added.already ? "/policy?added=already" : "/policy?added=1", { policy: added.policy });
    }
    case "/api/v1/policies/rules/delete": {
      const policy = service.deleteRule(tenantId, String(body.policyId || ""), String(body.ruleId || ""), actor);
      return done(request, "/policy", { policy });
    }
    case "/api/v1/policies/archive": {
      const policy = service.archivePolicy(tenantId, String(body.policyId || ""), actor);
      return done(request, "/policy", { policy });
    }
    case "/api/v1/policies/import": {
      const policy = service.importPolicy(tenantId, String(body.policyId || ""), {
        name: typeof body.name === "string" ? body.name : undefined,
        priority: body.priority !== undefined ? Number(body.priority) : undefined,
        document: body.document as PolicyDocument | undefined,
      }, actor);
      return done(request, `/policies/${encodeURIComponent(policy.id)}`, { policy });
    }
    case "/api/v1/policies/rollback": {
      const policy = service.rollbackPolicy(tenantId, String(body.policyId || ""), Number(body.version || 0), actor, String(body.reason || ""));
      return done(request, `/policies/${encodeURIComponent(policy.id)}`, { policy });
    }
    case "/api/v1/rbac/assignments": {
      return json({ assignment: service.saveRoleAssignment(tenantId, body, actor) });
    }
    case "/api/v1/rbac/assignments/delete": {
      return json(service.deleteRoleAssignment(tenantId, String(body.memberId || ""), actor));
    }
    case "/api/v1/users/role": {
      return json({ user: service.saveConsoleUserRole(tenantId, body, actor) });
    }
    case "/api/v1/notifications/channels": {
      return json({ channel: service.saveNotifyChannel(tenantId, body, actor) });
    }
    case "/api/v1/notifications/channels/delete": {
      return json(service.deleteNotifyChannel(tenantId, String(body.id || ""), actor));
    }
    case "/api/v1/notifications/test": {
      return json(await service.testNotifyChannel(tenantId, String(body.id || body.channelId || ""), actor));
    }
    case "/api/v1/policy/simulate": {
      const result = service.simulate(tenantId, {
        policyId: String(body.policyId || ""),
        endpointId: String(body.endpointId || ""),
        at: String(body.at || ""),
        device: {
          vendorId: String((body.device as { vendorId?: string } | undefined)?.vendorId || body.vendorId || ""),
          productId: String((body.device as { productId?: string } | undefined)?.productId || body.productId || ""),
          serial: String((body.device as { serial?: string } | undefined)?.serial || body.serial || ""),
          class: String((body.device as { class?: string } | undefined)?.class || body.className || "storage"),
          name: String((body.device as { name?: string } | undefined)?.name || body.deviceName || ""),
          encrypted: (body.device as { encrypted?: boolean | null } | undefined)?.encrypted,
        },
        hostname: String(body.hostname || ""),
        ipAddress: String(body.ipAddress || body.ip || ""),
        tags: Array.isArray(body.tags) ? body.tags.map((item) => String(item)) : undefined,
        os: String(body.os || ""),
        domain: String(body.domain || ""),
        user: { upn: String((body.user as { upn?: string } | undefined)?.upn || body.upn || ""), sid: String((body.user as { sid?: string } | undefined)?.sid || body.sid || ""), groupIds: Array.isArray((body.user as { groupIds?: unknown } | undefined)?.groupIds) ? ((body.user as { groupIds: unknown[] }).groupIds).map((item) => String(item)) : undefined },
      }, actor);
      return json(result);
    }
    case "/api/v1/tokens": {
      const created = service.createToken(tenantId, String(body.label || "Enrollment"), 7 * 24 * 3600_000, actor);
      return json(created);
    }
    case "/api/v1/tokens/revoke": {
      return json(service.revokeToken(tenantId, String(body.tokenId || body.id || ""), actor));
    }
    case "/api/v1/directory/sync": {
      const snapshot = await service.sync(tenantId, viewer.stage, actor);
      return done(request, String(body.next || "") === "/connectors" ? "/connectors" : "/directory", snapshot);
    }
    case "/api/v1/connectors/ad": {
      const saved = service.saveAdConnector(tenantId, body, actor);
      return done(request, "/connectors", { connector: saved });
    }
    case "/api/v1/settings/oidc": {
      return done(request, "/settings", { oidc: service.saveOidc(tenantId, body, actor, requestOrigin(request)) });
    }
    case "/api/v1/settings/saml": {
      return done(request, "/settings", { saml: service.saveSaml(tenantId, body, actor, requestOrigin(request)) });
    }
    case "/api/v1/settings/oidc/test": {
      return json(await service.testOidc(tenantId, actor));
    }
    case "/api/v1/settings/scim/token": {
      return json(service.rotateScimToken(tenantId, actor));
    }
    case "/api/v1/settings/scim/revoke": {
      return json(service.revokeScimToken(tenantId, String(body.id || ""), actor));
    }
    case "/api/v1/reports/push-agent": {
      const hostnames = Array.isArray(body.hostnames) ? body.hostnames.map((item) => String(item)) : String(body.hostnames || "").split(",").map((item) => item.trim()).filter(Boolean);
      return json(service.pushAgentBundle(tenantId, hostnames, requestOrigin(request)));
    }
    case "/api/v1/grants/approve": {
      const grant = await service.approve(tenantId, String(body.grantId || ""), body.minutes ? Number(body.minutes) : undefined, actor, viewer.stage, String(body.comment || ""));
      return done(request, `/access?issued=${encodeURIComponent(grant.id)}`, { grant });
    }
    case "/api/v1/grants/deny": {
      const grant = await service.deny(tenantId, String(body.grantId || ""), actor, viewer.stage, String(body.comment || ""));
      return done(request, "/access", { grant });
    }
    case "/api/v1/grants/revoke": {
      const grant = await service.revokeGrant(tenantId, String(body.grantId || ""), actor, String(body.reason || body.comment || ""));
      return done(request, "/access", { grant });
    }
    case "/api/v1/grants/issue": {
      const grant = await service.issueGrant(tenantId, {
        endpointId: String(body.endpointId || ""),
        vendorId: String(body.vendorId || ""),
        productId: String(body.productId || ""),
        serial: String(body.serial || ""),
        className: String(body.className || "storage"),
        name: String(body.name || ""),
        reason: String(body.reason || "Allowed from the console"),
        minutes: body.minutes ? Number(body.minutes) : 30,
        subjectUpn: String(body.subjectUpn || ""),
        subjectSid: String(body.subjectSid || ""),
        access: body.access === "write" ? "write" : "read",
      }, actor, viewer.stage);
      return done(request, `/access?issued=${encodeURIComponent(grant.id)}`, { grant });
    }
    case "/api/v1/exceptions": {
      const added = service.addException(tenantId, String(body.policyId || service.baselinePolicy(tenantId).id), {
        kind: body.kind === "device" || body.kind === "computer" ? body.kind : "user",
        access: body.access === "read" || body.access === "deny" ? body.access : "allow",
        upn: String(body.upn || ""),
        sid: String(body.sid || ""),
        vendorId: String(body.vendorId || ""),
        productId: String(body.productId || ""),
        serial: String(body.serial || ""),
        endpointId: String(body.endpointId || ""),
        hostname: String(body.hostname || ""),
        reason: String(body.reason || ""),
        owner: String(body.owner || actor.label),
        expiresAt: String(body.expiresAt || ""),
        noExpiry: body.noExpiry === "1" || body.noExpiry === true,
        scanExempt: body.scanExempt === "1" || body.scanExempt === true,
        encryptionExempt: body.encryptionExempt === "1" || body.encryptionExempt === true,
        limitUsers: listField(body.limitUsers),
        limitGroupIds: listField(body.limitGroupIds),
      }, actor);
      return done(request, added.already ? "/policy?added=already" : "/policy?added=1", { policy: added.policy });
    }
    case "/api/v1/exceptions/delete": {
      const policy = service.removeException(tenantId, String(body.policyId || ""), String(body.exceptionId || ""), actor);
      return done(request, "/policy", { policy });
    }
    case "/api/v1/reviews/start": {
      const campaign = service.startReview(tenantId, actor, { name: String(body.name || ""), days: body.days ? Number(body.days) : 90, autoRevoke: String(body.autoRevoke || "0") === "1" });
      return done(request, "/review", { campaign });
    }
    case "/api/v1/reviews/decide": {
      const campaign = service.decideReview(tenantId, actor, {
        campaignId: String(body.campaignId || ""),
        itemId: String(body.itemId || ""),
        decision: body.decision === "revoked" ? "revoked" : "certified",
        reason: String(body.reason || ""),
        denyUser: body.denyUser !== "0",
      });
      return done(request, "/review", { campaign });
    }
    case "/api/v1/siem/retry": {
      return json(service.retrySiem(tenantId, actor));
    }
    case "/api/v1/siem/test": {
      return done(request, "/connectors", await service.testSiem(tenantId, actor));
    }
    case "/api/v1/siem/destinations": {
      const saved = service.saveDestination(tenantId, body, actor);
      return done(request, "/connectors", { destination: saved });
    }
    case "/api/v1/siem/destinations/delete": {
      const deleted = service.deleteDestination(tenantId, String(body.id || ""), actor);
      return done(request, "/connectors", { deleted });
    }
    case "/api/v1/quick/device": {
      const result = service.quickDeviceAction(tenantId, {
        vendorId: String(body.vendorId || ""), productId: String(body.productId || ""), serial: String(body.serial || ""),
        className: String(body.className || ""), name: String(body.name || ""), action: String(body.action || ""),
      }, actor);
      return done(request, "/devices", result);
    }
    case "/api/v1/quick/endpoint": {
      const result = service.quickEndpointAccess(tenantId, String(body.endpointId || ""), String(body.action || ""), actor);
      return done(request, "/endpoints", result);
    }
    case "/api/v1/quick/policy": {
      const policy = service.quickPolicyAccess(tenantId, String(body.policyId || ""), String(body.action || ""), actor);
      return done(request, "/policies", { policyId: policy.id });
    }
    case "/api/v1/endpoints/tags": {
      const saved = service.setEndpointTags(tenantId, String(body.endpointId || ""), Array.isArray(body.tags) ? body.tags.map((item) => String(item)) : String(body.tags || "").split(","), actor);
      return done(request, `/endpoints/${encodeURIComponent(saved.endpointId)}`, saved);
    }
    case "/api/v1/endpoints/policy": {
      requireNotAuditor(viewer, access);
      const assigned = service.assignEndpointPolicy(tenantId, String(body.endpointId || ""), String(body.policyId || ""), actor);
      return done(request, `/endpoints/${encodeURIComponent(assigned.endpointId)}`, { assigned });
    }
    case "/api/v1/endpoints/sync": {
      requireRole(viewer, "approver", access);
      requireNotAuditor(viewer, access);
      const sync = service.requestSync(tenantId, String(body.endpointId || ""), actor);
      return done(request, "/endpoints", { sync });
    }
    case "/api/v1/endpoints/update": {
      requireRole(viewer, "approver", access);
      requireNotAuditor(viewer, access);
      const update = service.requestUpdate(tenantId, String(body.endpointId || ""), actor);
      return done(request, "/endpoints", { update });
    }
    case "/api/v1/updates/policy": {
      requireRole(viewer, "admin", access);
      requireNotAuditor(viewer, access);
      const policy = service.setUpdatePolicy(tenantId, {
        autoUpdateEnabled: body.autoUpdateEnabled === undefined ? undefined : body.autoUpdateEnabled === true || body.autoUpdateEnabled === "1" || body.autoUpdateEnabled === "on",
        paused: body.paused === undefined ? undefined : body.paused === true || body.paused === "1" || body.paused === "on",
        targetVersion: body.targetVersion === undefined ? undefined : String(body.targetVersion || ""),
        minVersion: body.minVersion === undefined ? undefined : String(body.minVersion || ""),
      }, actor);
      return done(request, "/setup", { policy });
    }
    case "/api/v1/scan-exceptions": {
      const row = service.addScanException(tenantId, String(body.policyId || service.baselinePolicy(tenantId).id), {
        kind: body.kind as "serial" | "sha256" | "path" | "user" | "group",
        serial: String(body.serial || ""), sha256: String(body.sha256 || ""), pathPattern: String(body.pathPattern || ""),
        upn: String(body.upn || ""), groupId: String(body.groupId || ""), owner: String(body.owner || ""), reason: String(body.reason || ""),
        expiresAt: String(body.expiresAt || ""),
      }, actor);
      return done(request, "/scans", { exception: row });
    }
    case "/api/v1/scan-exceptions/delete": {
      service.removeScanException(tenantId, String(body.policyId || ""), String(body.exceptionId || ""), actor);
      return done(request, "/scans", { ok: true });
    }
    case "/api/v1/insights/revoke": {
      service.revokeUnused(tenantId, { policyId: String(body.policyId || ""), kind: String(body.kind || ""), name: String(body.name || ""), exceptionId: String(body.exceptionId || "") }, actor);
      return done(request, "/insights", { ok: true });
    }
    case "/api/v1/insights/review": {
      const campaign = service.reviewUnused(tenantId, actor, String(body.name || ""));
      return done(request, "/review", { campaign });
    }
    case "/api/v1/insights/anomaly": {
      const row = service.setAnomalyStatus(tenantId, String(body.id || ""), String(body.status || ""), actor);
      return done(request, "/insights", { anomaly: row });
    }
    case "/api/v1/settings/pin": {
      const saved = service.setUninstallPin(tenantId, String(body.pin || ""), actor);
      return done(request, "/settings", saved);
    }
    case "/api/v1/endpoints/pin": {
      const saved = service.setUninstallPin(tenantId, String(body.pin || ""), actor, String(body.endpointId || ""));
      return done(request, `/endpoints/${encodeURIComponent(String(body.endpointId || ""))}`, saved);
    }
    case "/api/v1/breakglass/issue": {
      const issued = service.issueBreakGlassCode(tenantId, { endpointId: String(body.endpointId || ""), minutes: Number(body.minutes || 60), reason: String(body.reason || ""), ticket: String(body.ticket || "") }, actor);
      return done(request, "/access", issued);
    }
    case "/api/v1/dlp/save": {
      const policy = service.saveDlp(tenantId, String(body.policyId || ""), body.dlp as DlpSettings, actor);
      return done(request, "/dlp", { policyId: policy.id });
    }
    case "/api/v1/purview/sync": {
      const snapshot = await service.syncPurview(tenantId, viewer.stage, actor);
      return done(request, String(body.next || "") === "/dlp" ? "/dlp" : "/connectors", snapshot);
    }
    case "/api/v1/purview/labels/custom": {
      const label = service.addCustomPurviewLabel(tenantId, {
        id: String(body.id || body.guid || ""),
        name: String(body.name || ""),
        description: String(body.description || ""),
        parentId: String(body.parentId || ""),
        color: String(body.color || ""),
        priority: body.priority === undefined ? undefined : Number(body.priority),
        isActive: body.isActive === undefined ? true : body.isActive === true || body.isActive === "true" || body.isActive === "1",
      }, actor);
      return done(request, "/dlp", { label });
    }
    case "/api/v1/purview/labels/custom/delete": {
      const result = service.removeCustomPurviewLabel(tenantId, String(body.id || body.guid || ""), actor);
      return done(request, "/dlp", result);
    }
    case "/api/v1/onboarding/ad": {
      requirePermission(service, tenantId, actor, "endpoints:manage");
      return json(service.onboardingAd(tenantId, { url: String(body.url || ""), baseDn: String(body.baseDn || ""), bindDn: String(body.bindDn || "") }));
    }
    case "/api/v1/onboarding/device": {
      const result = service.onboardDevice(tenantId, {
        policyId: String(body.policyId || ""), vendorId: String(body.vendorId || ""), productId: String(body.productId || ""),
        serial: String(body.serial || ""), className: String(body.className || "storage"), owner: String(body.owner || ""),
        encryption: body.encryption === true || body.encryption === "1", scanException: body.scanException === true || body.scanException === "1",
        reason: String(body.reason || ""),
      }, actor);
      return done(request, "/onboarding", { result });
    }
    case "/api/v1/onboarding/users": {
      const preview = service.onboardingUsers(tenantId, { source: String(body.source || ""), upn: String(body.upn || ""), policyId: String(body.policyId || ""), approverGroupId: String(body.approverGroupId || "") });
      return done(request, "/onboarding", { preview });
    }
    case "/api/v1/endpoints/revoke": {
      const revoked = service.revokeEndpoint(tenantId, String(body.endpointId || ""), actor);
      return done(request, "/endpoints", { revoked });
    }
    case "/api/v1/endpoints/archive": {
      const archived = service.archiveEndpoint(tenantId, String(body.endpointId || ""), actor);
      return done(request, "/endpoints", { archived });
    }
    case "/api/v1/endpoints/restore": {
      const restored = service.restoreEndpoint(tenantId, String(body.endpointId || ""), actor);
      return done(request, "/endpoints?archived=1", { restored });
    }
    case "/api/v1/endpoints/archive-policy": {
      const policy = service.setArchiveSettings(tenantId, {
        autoArchiveRevoked: body.autoArchiveRevoked === true || body.autoArchiveRevoked === "1" || body.autoArchiveRevoked === "on",
        autoArchiveStaleDays: body.autoArchiveStaleDays === undefined ? undefined : Number(body.autoArchiveStaleDays),
      }, actor);
      return done(request, "/endpoints", { policy });
    }
    default:
      return json({ error: "Not found." }, 404);
  }
}

async function agent(request: Request, url: URL, options: HandleOptions): Promise<Response> {
  if (request.method !== "GET" && request.method !== "POST") return json({ error: "Not found." }, 404);
  url = new URL(request.url);
  url.pathname = canonicalAgentPath(url.pathname);
  const store = await storeFor(deploymentStage());
  const service = new Service(store);
  const pathname = agentUpdatePath(url.pathname) || url.pathname;
  if (url.pathname === "/api/v1/enroll" && request.method === "POST") {
    if (!admit(options, "enroll", options.clientIp || "local")) return json({ error: "Too many enrollment attempts. Wait a minute and try again." }, 429);
    const body = await readJson(request);
    const header = request.headers.get("authorization") || "";
    const token = header.toLowerCase().startsWith("bearer ") ? header.slice(7).trim() : "";
    const enrolled = service.enroll(token, {
      hostname: String(body.hostname || ""),
      os: String(body.os || ""),
      osVersion: String(body.osVersion || ""),
      agentVersion: String(body.agentVersion || ""),
      csrPem: String(body.csrPem || ""),
      machineId: String(body.machineId || ""),
      agentToken: String(body.agentToken || request.headers.get("x-portcrest-agent-token") || ""),
      certFingerprint: options.clientCertFingerprint || "",
    });
    const signed = await signCsr(enrolled.csrPem);
    enrolled.endpoint.certFingerprint = signed.fingerprint;
    service.finishEnroll(enrolled.endpoint.id, signed.fingerprint, String(body.devicePublicKey || ""));
    const policy = service.agentPolicy(enrolled.endpoint);
    return json({
      endpointId: enrolled.endpoint.id,
      token: enrolled.plainToken,
      signingKey: publicKey(),
      certPem: signed.certPem,
      caPem: signed.caPem,
      policy,
    });
  }
  const endpoint = await agentEndpoint(service, store, request, url, options.clientCertFingerprint, Boolean(options.mtls));
  if (request.method === "GET" && pathname === "/api/v1/agent/update/manifest") {
    return json(service.agentUpdateManifest(endpoint));
  }
  const updateBinary = pathname.match(/^\/api\/v1\/agent\/update\/binary\/(agent|tray)$/);
  if (request.method === "GET" && updateBinary) {
    try {
      const payload = service.agentUpdateBinary(endpoint, updateBinary[1]);
      return new Response(new Uint8Array(payload.bytes), {
        status: 200,
        headers: {
          "content-type": "application/octet-stream",
          "content-disposition": `attachment; filename="${payload.fileName}"`,
          "content-length": String(payload.size),
          "x-usbc-sha256": payload.sha256,
          "cache-control": "private, no-store",
        },
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : "The update binary is not available.";
      throw new ServiceError(message.includes("rejected") ? 400 : 404, message);
    }
  }
  if (pathname.startsWith("/api/v1/agent/update/")) return json({ error: "Not found." }, 404);
  if (request.method === "GET" && (url.pathname === "/api/v1/agent/signatures/active" || url.pathname === "/gateway/v1/signatures/active")) {
    return signatureDownload(service.agentSignature(endpoint, "active"));
  }
  const signatureFile = url.pathname.match(/^\/api\/v1\/agent\/signatures\/([A-Za-z0-9_-]+)$/);
  if (request.method === "GET" && signatureFile) return signatureDownload(service.agentSignature(endpoint, signatureFile[1]));
  if (url.pathname === "/api/v1/agent/refresh" && request.method === "POST") return json(service.refreshToken(endpoint));
  if (url.pathname === "/api/v1/agent/policy" && request.method === "GET") return json(service.agentPolicy(endpoint));
  const body = request.method === "POST" ? await readJson(request) : {};
  if (url.pathname === "/api/v1/agent/policy" && request.method === "POST") {
    const sessions = Array.isArray(body.sessions) ? body.sessions.map((session) => ({
      upn: String(session?.upn || ""),
      sid: String(session?.sid || ""),
      name: String(session?.name || ""),
      objectId: String(session?.objectId || ""),
      locked: Boolean(session?.locked),
      active: session?.active !== false,
      groupIds: Array.isArray(session?.groupIds) ? session.groupIds.map((item: unknown) => String(item)) : [],
    })) : [];
    return json(service.agentPolicy(endpoint, sessions));
  }
  if (url.pathname === "/api/v1/agent/usage" && request.method === "POST") {
    return json(service.recordUsage(endpoint, Array.isArray(body.records) ? body.records : []));
  }
  if (url.pathname === "/api/v1/agent/events" && request.method === "POST") {
    return json(service.ingest(endpoint, Array.isArray(body.events) ? body.events : []));
  }
  if (url.pathname === "/api/v1/agent/inventory" && request.method === "POST") {
    return json(service.inventory(endpoint, Array.isArray(body.devices) ? body.devices : []));
  }
  if (url.pathname === "/api/v1/agent/patches/inventory" && request.method === "POST") {
    return json(service.ingestPatchInventory(endpoint, body as { apps?: []; osUpdates?: []; winget?: []; rebootPending?: boolean; collectedAt?: string }));
  }
  if (url.pathname === "/api/v1/agent/patches/jobs" && request.method === "GET") {
    return json({ jobs: service.pendingPatchJobs(endpoint) });
  }
  if (url.pathname === "/api/v1/agent/patches/result" && request.method === "POST") {
    return json(service.reportPatchJob(endpoint, body as { jobId?: string; status?: string; exitCode?: number; detail?: string; rebootRequired?: boolean; results?: unknown }));
  }
  const patchPackage = url.pathname.match(/^\/api\/v1\/agent\/patches\/packages\/([A-Za-z0-9_-]+)$/);
  if (request.method === "GET" && patchPackage) {
    const payload = await service.agentPatchPackage(endpoint, patchPackage[1]);
    return new Response(new Uint8Array(payload.bytes), {
      status: 200,
      headers: {
        "content-type": "application/octet-stream",
        "content-disposition": `attachment; filename="${payload.pack.storedName}"`,
        "content-length": String(payload.bytes.length),
        "x-usbc-sha256": payload.pack.sha256,
        "cache-control": "private, no-store",
      },
    });
  }
  if (url.pathname === "/api/v1/agent/heartbeat" && request.method === "POST") {
    return json(service.heartbeat(endpoint, {
      agentVersion: String(body.agentVersion || ""),
      entraDeviceId: String(body.entraDeviceId || ""),
      machineId: String(body.machineId || ""),
      adGroups: Array.isArray(body.adGroups) ? body.adGroups.map((item) => String(item)) : undefined,
      appliedPolicyVersion: body.appliedPolicyVersion === undefined ? undefined : Number(body.appliedPolicyVersion),
      appliedPolicyHash: body.appliedPolicyHash === undefined ? undefined : String(body.appliedPolicyHash || ""),
      syncGeneration: body.syncGeneration === undefined ? undefined : Number(body.syncGeneration),
      signatureSha256: String(body.signatureSha256 || ""),
      signatureVersion: String(body.signatureVersion || ""),
      yaraSignatureSha256: String(body.yaraSignatureSha256 || ""),
      yaraSignatureVersion: String(body.yaraSignatureVersion || ""),
      trayVersion: String(body.trayVersion || ""),
      updateStatus: String(body.updateStatus || ""),
      updateError: String(body.updateError || ""),
      consoleUser: String(body.consoleUser || ""),
      userSid: String(body.userSid || ""),
      userUpn: String(body.userUpn || ""),
      groupIds: Array.isArray(body.groupIds) ? body.groupIds.map((item) => String(item)) : undefined,
      ipAddresses: Array.isArray(body.ipAddresses) ? body.ipAddresses.map((item) => String(item)) : undefined,
      clientIp: options.clientIp || "",
      domain: String(body.domain || ""),
    }));
  }
  if (url.pathname === "/api/v1/agent/access" && request.method === "POST") {
    return json(service.requestAccess(endpoint, {
      reason: String(body.reason || ""),
      minutes: body.minutes ? Number(body.minutes) : undefined,
      vendorId: String(body.vendorId || ""),
      productId: String(body.productId || ""),
      serial: String(body.serial || ""),
      className: String(body.className || ""),
      name: String(body.name || ""),
      clientRequestId: String(body.clientRequestId || ""),
      subjectUpn: String(body.subjectUpn || ""),
      subjectSid: String(body.subjectSid || ""),
      access: body.access === "read" ? "read" : "write",
    }));
  }
  if (url.pathname === "/api/v1/agent/access/end" && request.method === "POST") {
    return json(service.endOwnGrant(endpoint, String(body.grantId || body.id || "")));
  }
  if (url.pathname === "/api/v1/agent/unlock" && request.method === "POST") {
    const ip = options.clientIp || "local";
    if (!admit(options, "unlock", `${ip}:${endpoint.id}`)) return json({ error: "Too many unlock attempts. Wait a minute and try again." }, 429);
    return json(service.reportUnlock(endpoint, body as { code?: string; vendorId?: string; productId?: string; serial?: string; className?: string }));
  }
  if (url.pathname === "/api/v1/agent/breakglass" && request.method === "POST") {
    return json(service.reportBreakGlass(endpoint, String(body.code || body.token || "")));
  }
  if (url.pathname === "/api/v1/agent/forensics" && request.method === "POST") {
    return json(service.recordForensics(endpoint, Array.isArray(body.records) ? body.records : []));
  }
  if (url.pathname === "/api/v1/agent/tamper" && request.method === "POST") {
    const checked = service.verifyUninstallPin(endpoint.tenantId, String(body.pin || ""), endpoint.id);
    if (!checked.ok) return json({ error: "The uninstall PIN was rejected." }, 403);
    return json({ ok: true });
  }
  return json({ error: "Not found." }, 404);
}

async function agentEndpoint(service: Service, store: Store, request: Request, url: URL, fingerprint?: string, mtls = false) {
  const deviceId = (request.headers.get("x-portcrest-endpoint-id") || "").trim();
  if (mtls && deviceId && !fingerprint) {
    throw new ServiceError(401, "A client certificate is required.");
  }
  if (!mtls && deviceId) {
    const endpoint = store.getEndpoint(deviceId);
    if (!endpoint || endpoint.revokedAt) throw new ServiceError(401, "Unauthorized");
    if (!endpoint.devicePublicKey) throw new ServiceError(401, "This computer has no registered device key.");
    const body = Buffer.from(await request.clone().arrayBuffer());
    const checked = verifyDeviceSignature({
      publicKey: endpoint.devicePublicKey,
      method: request.method,
      path: url.pathname,
      query: url.search.startsWith("?") ? url.search.slice(1) : url.search,
      timestamp: request.headers.get("x-portcrest-timestamp") || "",
      nonce: request.headers.get("x-portcrest-nonce") || "",
      signature: request.headers.get("x-portcrest-signature") || "",
      body,
      endpointId: endpoint.id,
    });
    if (!checked.ok) throw new ServiceError(401, checked.reason);
    const header = request.headers.get("authorization") || "";
    const token = header.toLowerCase().startsWith("bearer ") ? header.slice(7).trim() : "";
    if (url.pathname !== "/api/v1/agent/refresh") service.assertAgentCredential(endpoint, token);
    return endpoint;
  }
  if (!fingerprint) throw new ServiceError(401, "A client certificate is required.");
  const endpoint = store.endpointByCert(fingerprint);
  if (!endpoint || endpoint.revokedAt) throw new ServiceError(401, "Unauthorized");
  const header = request.headers.get("authorization") || "";
  const token = header.toLowerCase().startsWith("bearer ") ? header.slice(7).trim() : "";
  const path = new URL(request.url).pathname;
  if (path === "/api/v1/agent/refresh") return endpoint;
  service.assertAgentCredential(endpoint, token);
  return endpoint;
}

export function canonicalAgentPath(pathname: string): string {
  if (pathname === "/api/agent/enroll") return "/api/v1/enroll";
  if (pathname.startsWith("/api/agent/")) return `/api/v1/agent/${pathname.slice("/api/agent/".length)}`;
  return pathname;
}

export function agentGatewayPath(pathname: string): boolean {
  const path = canonicalAgentPath(pathname);
  return path.startsWith("/api/v1/agent") || path === "/api/v1/enroll" || pathname.startsWith("/gateway/v1/") || pathname.startsWith("/v1/agent/");
}

async function patchApi(request: Request, url: URL, viewer: Viewer, service: Service, actor: Actor, tenantIdFor: (requested?: string) => string, access?: EffectiveAccess): Promise<Response> {
  const cookieTenant = tenantIdFor(tenantOf(request, url));
  const tenantId = cookieTenant;
  if (request.method !== "GET" && request.method !== "HEAD") {
    // Permission is enforced against the exact tenant being mutated after the body is read.
  }
  if (request.method === "GET" && url.pathname === "/api/v1/patches") {
    return json(service.patchOverview(tenantId, url.searchParams.get("q") || ""));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/patches/inventory") {
    return json({ rows: service.softwareInventory(tenantId, url.searchParams.get("q") || "") });
  }
  if (request.method === "GET" && url.pathname === "/api/v1/patches/inventory.csv") {
    return file(service.softwareInventoryCsv(tenantId, url.searchParams.get("q") || ""), "text/csv; charset=utf-8", "portcrest-software-inventory.csv");
  }
  if (request.method === "GET" && url.pathname === "/api/v1/patches/packages") {
    return json({ packages: service.patchPackages(tenantId), storage: service.patchStorageCard() });
  }
  if (request.method === "GET" && url.pathname === "/api/v1/patches/catalog") {
    return json(service.packageLibrary(tenantId));
  }
  if (request.method === "GET" && url.pathname === "/api/v1/patches/jobs") {
    return json({ jobs: service.patchJobs(tenantId), history: service.patchJobHistory(tenantId, url.searchParams.get("endpointId") || "") });
  }
  if (request.method === "GET" && url.pathname === "/api/v1/patches/storage") {
    requireRole(viewer, "admin", access);
    return json({ ...service.patchStorageCard(), proxy: service.publicPatchProxy(tenantId) });
  }
  if (request.method === "GET" && url.pathname === "/api/v1/patches/proxy/test") {
    requireRole(viewer, "admin", access);
    return json(await service.testPatchProxy(tenantId, actor));
  }
  if (request.method === "GET" && url.pathname.startsWith("/api/v1/patches/endpoints/")) {
    const endpointId = decodeURIComponent(url.pathname.slice("/api/v1/patches/endpoints/".length));
    const endpoint = service.endpoints(tenantId).find((row) => row.id === endpointId);
    if (!endpoint) throw new ServiceError(404, "That computer was not found.");
    return json({
      inventory: service.patchInventory(tenantId, endpointId) || null,
      history: service.patchJobHistory(tenantId, endpointId),
      posture: service.endpointPatchPosture({ id: endpoint.id, tenantId }),
    });
  }
  if (request.method !== "POST" && request.method !== "DELETE") return json({ error: "Not found." }, 404);
  if (url.pathname === "/api/v1/patches/catalog/import" || url.pathname === "/api/v1/patches/catalog/refresh" || url.pathname === "/api/v1/patches/catalog/deploy") {
    const catalogBody = request.method === "POST" ? await readBody(request) : {};
    const catalogTenant = resolveMutationTenant(tenantIdFor, cookieTenant, String(catalogBody.tenantId || ""));
    service.requirePermission(catalogTenant, actor, "patches:manage");
    requireNotAuditor(viewer, service.accessFor(catalogTenant, actor));
    if (url.pathname === "/api/v1/patches/catalog/deploy") {
      const job = await service.deployCatalogPackage(catalogTenant, {
        catalogId: String(catalogBody.catalogId || catalogBody.id || ""),
        target: (catalogBody.target || { kind: catalogBody.endpointId ? "endpoint" : "all", endpointId: catalogBody.endpointId, groupId: catalogBody.groupId, ring: catalogBody.ring }) as { kind?: string; endpointId?: string; groupId?: string; ring?: string },
      }, actor);
      return json({ job });
    }
    const saved = await service.importCatalogPackage(catalogTenant, {
      catalogId: String(catalogBody.catalogId || catalogBody.id || ""),
      url: catalogBody.url ? String(catalogBody.url) : "",
      refresh: url.pathname === "/api/v1/patches/catalog/refresh" || Boolean(catalogBody.refresh),
    }, actor);
    return json({ package: saved });
  }
  if (request.method === "POST" && url.pathname === "/api/v1/patches/packages") {
    const upload = await readPatchUpload(request);
    const uploadTenant = resolveMutationTenant(tenantIdFor, cookieTenant, upload.tenantId);
    service.requirePermission(uploadTenant, actor, "patches:manage");
    requireNotAuditor(viewer, service.accessFor(uploadTenant, actor));
    const saved = await service.uploadPatchPackage(uploadTenant, upload, actor);
    return json({ package: saved });
  }
  const body = request.method === "POST" ? await readBody(request) : {};
  const scoped = resolveMutationTenant(tenantIdFor, cookieTenant, String(body.tenantId || ""));
  service.requirePermission(scoped, actor, "patches:manage");
  requireNotAuditor(viewer, service.accessFor(scoped, actor));
  if (url.pathname === "/api/v1/patches/packages/delete") {
    return json(await service.deletePatchPackage(scoped, String(body.packageId || body.id || ""), actor));
  }
  if (url.pathname === "/api/v1/patches/packages/cache") {
    const saved = await service.cachePatchPackage(scoped, {
      url: String(body.url || ""),
      filename: String(body.filename || ""),
      sha256: String(body.sha256 || ""),
      silentArgs: body.silentArgs,
      successExitCodes: body.successExitCodes,
    }, actor);
    return json({ package: saved });
  }
  if (url.pathname === "/api/v1/patches/proxy") {
    return json(service.savePatchProxy(scoped, { url: String(body.url || ""), token: String(body.token || "") }, actor));
  }
  if (url.pathname === "/api/v1/patches/proxy/test") {
    return json(await service.testPatchProxy(scoped, actor));
  }
  if (url.pathname === "/api/v1/patches/jobs") {
    const job = service.createPatchJob(scoped, {
      kind: String(body.kind || "scan"),
      mode: String(body.mode || ""),
      packageIds: Array.isArray(body.packageIds) ? body.packageIds.map((item) => String(item)) : String(body.packageIds || "").split(",").map((item) => item.trim()).filter(Boolean),
      kbs: Array.isArray(body.kbs) ? body.kbs.map((item) => String(item)) : [],
      packageId: String(body.packageId || ""),
      target: (body.target || { kind: body.endpointId ? "endpoint" : "all", endpointId: body.endpointId, groupId: body.groupId, ring: body.ring }) as { kind?: string; endpointId?: string; groupId?: string; ring?: string },
      maintenance: body.maintenance as { days: number[]; startHour: number; endHour: number } | null,
    }, actor);
    return json({ job });
  }
  if (url.pathname === "/api/v1/patches/settings") {
    return json(service.savePatchSettings(scoped, body as never, actor));
  }
  return json({ error: "Not found." }, 404);
}

async function readPatchUpload(request: Request): Promise<{ tenantId: string; filename: string; bytes: Buffer; silentArgs: unknown; successExitCodes: unknown }> {
  const type = request.headers.get("content-type") || "";
  const capped = await readRequestBytes(request, patchMaxBytes() + 64 * 1024);
  if (type.includes("application/json")) {
    const body = parseJsonBody(capped);
    const bytes = Buffer.from(String(body.contentBase64 || ""), "base64");
    if (!bytes.length) throw new ServiceError(400, "Choose an installer file.");
    return { tenantId: String(body.tenantId || ""), filename: String(body.filename || ""), bytes, silentArgs: body.silentArgs, successExitCodes: body.successExitCodes };
  }
  const replay = new Request(request.url, { method: request.method, headers: request.headers, body: new Uint8Array(capped) });
  const form = await replay.formData();
  const file = form.get("file") || form.get("package");
  if (!(file instanceof File)) throw new ServiceError(400, "Choose an installer file.");
  return {
    tenantId: String(form.get("tenantId") || ""),
    filename: file.name || String(form.get("filename") || ""),
    bytes: Buffer.from(await file.arrayBuffer()),
    silentArgs: String(form.get("silentArgs") || ""),
    successExitCodes: String(form.get("successExitCodes") || "0,3010").split(",").map((item) => Number(item.trim())),
  };
}

async function signatureApi(request: Request, url: URL, viewer: Viewer, service: Service, actor: Actor, tenantIdFor: (requested?: string) => string, access?: EffectiveAccess): Promise<Response> {
  if (request.method === "GET" && url.pathname === "/api/v1/av/signatures") {
    return json(service.signatureView(tenantIdFor(tenantOf(request, url))));
  }
  if (request.method === "DELETE") {
    const match = url.pathname.match(/^\/api\/v1\/av\/signatures\/([A-Za-z0-9_-]+)$/);
    if (!match) return json({ error: "Not found." }, 404);
    requireRole(viewer, "admin", access);
    requireNotAuditor(viewer, access);
    return json(service.deleteSignature(tenantIdFor(tenantOf(request, url)), match[1], actor));
  }
  if (request.method !== "POST") return json({ error: "Not found." }, 404);
  if (url.pathname === "/api/v1/av/signatures/upload") {
    const upload = await readSignatureUpload(request);
    const uploadTenant = resolveMutationTenant(tenantIdFor, tenantIdFor(tenantOf(request, url)), upload.tenantId);
    const uploadAccess = service.accessFor(uploadTenant, actor);
    requireRole(viewer, "admin", uploadAccess);
    requireNotAuditor(viewer, uploadAccess);
    const saved = service.importSignature(uploadTenant, upload, actor);
    return json({ signature: saved });
  }
  const body = await readBody(request);
  const tenantId = resolveMutationTenant(tenantIdFor, tenantIdFor(tenantOf(request, url)), String(body.tenantId || ""));
  const bodyAccess = service.accessFor(tenantId, actor);
  requireRole(viewer, "admin", bodyAccess);
  requireNotAuditor(viewer, bodyAccess);
  if (url.pathname === "/api/v1/av/signatures/fetch") {
    const saved = await service.fetchSignature(tenantId, { url: String(body.url || ""), sha256: String(body.sha256 || ""), engine: String(body.engine || ""), version: String(body.version || "") }, actor);
    return json({ signature: saved });
  }
  if (url.pathname === "/api/v1/av/signatures/sync") {
    const saved = await service.syncSignaturesOnline(tenantId, { engine: String(body.engine || "clamav") }, actor);
    return json({ signature: saved, settings: service.signatureSettings(tenantId) });
  }
  if (url.pathname === "/api/v1/av/signatures/settings") {
    return json(service.saveSignatureSettings(tenantId, { autoSync: body.autoSync === true }, actor));
  }
  const activate = url.pathname.match(/^\/api\/v1\/av\/signatures\/([A-Za-z0-9_-]+)\/activate$/);
  if (activate) return json(service.activateSignature(tenantId, activate[1], actor));
  return json({ error: "Not found." }, 404);
}

async function readSignatureUpload(request: Request): Promise<{ tenantId: string; filename: string; bytes: Buffer; sha256: string; engine: string; version: string }> {
  const type = request.headers.get("content-type") || "";
  const capped = await readRequestBytes(request, bodyLimit(new URL(request.url).pathname));
  if (type.includes("application/json")) {
    const body = parseJsonBody(capped);
    const bytes = Buffer.from(String(body.contentBase64 || ""), "base64");
    if (!String(body.contentBase64 || "").trim()) throw new ServiceError(400, "Choose a signature bundle file.");
    return { tenantId: String(body.tenantId || ""), filename: String(body.filename || ""), bytes, sha256: String(body.sha256 || ""), engine: String(body.engine || ""), version: String(body.version || "") };
  }
  const replay = new Request(request.url, { method: request.method, headers: request.headers, body: new Uint8Array(capped) });
  const form = await replay.formData();
  const file = form.get("file") || form.get("bundle");
  if (!(file instanceof File)) throw new ServiceError(400, "Choose a signature bundle file.");
  const bytes = Buffer.from(await file.arrayBuffer());
  let filename = "";
  try {
    filename = safeFileName(file.name || String(form.get("filename") || ""));
  } catch (error) {
    throw new ServiceError(400, error instanceof Error ? error.message : "That signature file name is not allowed.");
  }
  return {
    tenantId: String(form.get("tenantId") || ""),
    filename,
    bytes,
    sha256: String(form.get("sha256") || ""),
    engine: String(form.get("engine") || ""),
    version: String(form.get("version") || ""),
  };
}

function signatureDownload(payload: { record: { fileName: string; sha256: string; version: string; publishedAt: string }; bytes: Buffer }): Response {
  const filename = payload.record.fileName.replace(/[^A-Za-z0-9._-]/g, "") || "bundle.bin";
  return new Response(new Uint8Array(payload.bytes), {
    status: 200,
    headers: {
      "content-type": "application/octet-stream",
      "content-disposition": `attachment; filename="${filename}"`,
      "content-length": String(payload.bytes.length),
      "x-usbc-sha256": payload.record.sha256,
      "x-usbc-signature-version": payload.record.version,
      "x-usbc-published-at": payload.record.publishedAt,
      "cache-control": "private, no-store",
    },
  });
}

function deploymentStage(): "preview" | "production" {
  if (process.env.USBC_STAGE === "preview" || process.env.VERCEL_ENV === "preview") return "preview";
  if (process.env.USBC_STAGE === "production" || process.env.DATABASE_URL || process.env.PGHOST || process.env.DATA_DIR) return "production";
  return "preview";
}

function tenantOf(request: Request, url: URL): string {
  return url.searchParams.get("tenant") || readCookie(request.headers.get("cookie"), "usbc_tenant");
}

function toActor(viewer: Viewer): Actor {
  return { label: viewer.label, kind: viewer.kind, memberId: viewer.memberId, email: viewer.email, sid: viewer.sid, stage: viewer.stage, role: viewer.role };
}

function requireRole(viewer: Viewer, need: "admin" | "approver", access?: EffectiveAccess) {
  if (access) {
    if (access.bootstrapAdmin || access.role === "admin") return;
    if (need === "approver" && (access.role === "approver" || access.role === "operator" || access.permissions.includes("approvals:decide"))) return;
    throw new ServiceError(403, need === "admin" ? "Missing permission: rbac:manage" : "Missing permission: approvals:decide");
  }
  if (roleAllows(viewer.role, need)) return;
  throw new ServiceError(403, "Your account does not have the USB Control role for this action.");
}

function requirePermission(service: Service, tenantId: string, actor: Actor, permission: Permission, target?: ScopeTarget) {
  service.requirePermission(tenantId, actor, permission, target);
}

function enforceMutationPermission(service: Service, tenantId: string, actor: Actor, pathname: string, target?: ScopeTarget) {
  const permission = permissionForPath(pathname);
  if (!permission) return;
  service.requirePermission(tenantId, actor, permission, target);
}

function resolveMutationTenant(tenantIdFor: (requested?: string) => string, cookieTenant: string, requested: string): string {
  const wanted = requested.trim();
  if (wanted && wanted !== cookieTenant) throw new ServiceError(403, "The organization in this request does not match the selected organization.");
  return tenantIdFor(wanted || cookieTenant);
}

function scopeTargetFromBody(service: Service, tenantId: string, body: Record<string, unknown>): ScopeTarget | undefined {
  const endpointId = String(body.endpointId || "");
  const policyId = String(body.policyId || "");
  const grantId = String(body.grantId || "");
  try {
    if (endpointId) return service.scopeTargetForEndpoint(tenantId, endpointId);
    if (policyId) return service.scopeTargetForPolicy(tenantId, policyId);
    void grantId;
  } catch {
    return endpointId ? { endpointId } : policyId ? { policyGroupIds: [] } : undefined;
  }
  return undefined;
}

function permissionForPath(pathname: string): Permission | null {
  if (pathname.startsWith("/api/v1/policies") || pathname.startsWith("/api/v1/exceptions") || pathname === "/api/v1/quick/policy" || pathname === "/api/v1/quick/device" || pathname === "/api/v1/dlp/save" || pathname.startsWith("/api/v1/scan-exceptions")) return "policy:write";
  if (pathname === "/api/v1/grants/approve" || pathname === "/api/v1/grants/deny" || pathname === "/api/v1/grants/revoke" || pathname === "/api/v1/grants/issue" || pathname === "/api/v1/breakglass/issue") return "approvals:decide";
  if (pathname === "/api/v1/endpoints/sync" || pathname === "/api/v1/endpoints/update") return null;
  if (pathname.startsWith("/api/v1/endpoints") || pathname === "/api/v1/quick/endpoint") return "endpoints:manage";
  if (pathname.startsWith("/api/v1/patches")) return "patches:manage";
  if (pathname.startsWith("/api/v1/notifications")) return "webhooks:manage";
  if (pathname.startsWith("/api/v1/rbac") || pathname.startsWith("/api/v1/users")) return "rbac:manage";
  return null;
}

function requireNotAuditor(viewer: Viewer, access?: EffectiveAccess) {
  if (access?.bootstrapAdmin || access?.role === "admin" || access?.role === "operator" || access?.role === "approver") return;
  const role = access?.role || viewer.role;
  if (role === "auditor" || role === "requester" || role === "viewer") throw new ServiceError(403, "Your account does not have the USB Control role for this action.");
}

function requireRequesterConsole(viewer: Viewer, method: string, pathname: string, access?: EffectiveAccess) {
  const role = access?.role || viewer.role;
  if (role !== "requester") return;
  const verb = method.toUpperCase();
  if (verb === "GET" && pathname === "/api/v1/my-access") return;
  if (verb === "GET" && pathname === "/api/v1/rbac/me") return;
  if (verb === "POST" && pathname === "/api/v1/tenants/select") return;
  throw new ServiceError(403, "Your account can only view and follow its own USB access requests.");
}

function scimInactive(store: Store, tenantId: string, viewer: Viewer): boolean {
  const email = (viewer.email || "").trim().toLowerCase();
  const oid = (viewer.memberId || "").trim();
  for (const row of store.listRecords(tenantId, "scim-user")) {
    const user = row.json as { active?: boolean; externalId?: string; userName?: string; emails?: { value?: string }[] };
    const names = [user.userName || "", ...(user.emails || []).map((item) => item.value || "")].map((item) => item.trim().toLowerCase());
    const matched = (user.externalId && (user.externalId === oid || user.externalId.toLowerCase() === email)) || names.includes(email) || names.includes(oid.toLowerCase());
    if (matched && user.active === false) return true;
  }
  return false;
}

export function organizationFor(store: Store, viewer: Viewer, requested: string, env: NodeJS.ProcessEnv = process.env): string {
  if (viewer.mode === "entra" && allowAllTenantUsers(env) && viewer.tid) {
    const matches = store.listTenants().filter((tenant) => tenant.entraTenantId && tenant.entraTenantId === viewer.tid);
    if (matches.length === 1 && scimInactive(store, matches[0].id, viewer)) {
      throw new ServiceError(403, "This account is not allowed to open this console.");
    }
    if (matches.length === 1 && !store.membership(matches[0].id, viewer.memberId)) {
      const role = viewer.role === "admin" || viewer.role === "approver" || viewer.role === "auditor" || viewer.role === "manager" || viewer.role === "requester" || viewer.role === "viewer" || viewer.role === "operator" ? viewer.role : "requester";
      store.insertMembership({
        id: `mem_${matches[0].id}_${viewer.memberId}`.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 80),
        tenantId: matches[0].id,
        memberId: viewer.memberId,
        role,
      });
    }
  }
  const rows = store.listMemberships(viewer.memberId);
  if (rows.length === 0) throw new ServiceError(404, "No organization is set up yet.");
  const chosen = requested && rows.some((row) => row.tenantId === requested) ? requested : requested ? "" : rows[0].tenantId;
  if (requested && !chosen) throw new ServiceError(403, "You are not a member of that organization.");
  const tenantId = chosen || rows[0].tenantId;
  if (scimInactive(store, tenantId, viewer)) throw new ServiceError(403, "This account is not allowed to open this console.");
  return tenantId;
}

function admit(options: HandleOptions, kind: "enroll" | "auth" | "unlock", key: string): boolean {
  const limiter = options.limiters?.[kind] || (kind === "enroll" ? enrollLimiter : kind === "auth" ? authLimiter : unlockLimiter);
  return limiter.allow(key);
}

async function readBody(request: Request): Promise<Record<string, unknown>> {
  const type = request.headers.get("content-type") || "";
  if (type.includes("application/json")) return readJson(request);
  const form = await request.formData();
  const out: Record<string, unknown> = {};
  for (const [key, value] of form.entries()) if (typeof value === "string") out[key] = value;
  return out;
}

export async function readRequestBytes(request: Request, cap: number): Promise<Buffer> {
  const reader = request.body?.getReader();
  if (!reader) {
    const bytes = Buffer.from(await request.arrayBuffer());
    if (bytes.length > cap) throw new ServiceError(413, "That upload is too large.");
    return bytes;
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const step = await reader.read();
    if (step.done) break;
    total += step.value.byteLength;
    if (total > cap) {
      await reader.cancel();
      throw new ServiceError(413, "That upload is too large.");
    }
    chunks.push(Buffer.from(step.value));
  }
  return Buffer.concat(chunks);
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  const bytes = await readRequestBytes(request, bodyLimit(new URL(request.url).pathname));
  return parseJsonBody(bytes);
}

function parseJsonBody(bytes: Buffer): Record<string, unknown> {
  const text = bytes.toString("utf8");
  if (!text.trim()) return {};
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { events: parsed };
    return parsed as Record<string, unknown>;
  } catch {
    throw new ServiceError(400, "The request was not valid JSON.");
  }
}

function listField(value: unknown): string[] {
  if (Array.isArray(value)) return value.map((item) => String(item)).filter(Boolean);
  if (typeof value === "string" && value.trim()) return value.split(",").map((item) => item.trim()).filter(Boolean);
  return [];
}

function csvCell(value: string): string {
  const text = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function wantsJson(request: Request): boolean {
  const type = request.headers.get("content-type") || "";
  const accept = request.headers.get("accept") || "";
  return type.includes("application/json") || accept.includes("application/json");
}

function wantsBrowserPage(request: Request): boolean {
  if (wantsJson(request)) return false;
  const dest = (request.headers.get("sec-fetch-dest") || "").toLowerCase();
  if (dest === "document" || dest === "iframe") return true;
  const accept = request.headers.get("accept") || "";
  return accept.includes("text/html");
}

function sameBrowserOrigin(left: string, right: string): boolean {
  if (left === right) return true;
  try {
    const a = new URL(left);
    const b = new URL(right);
    const loopback = new Set(["localhost", "127.0.0.1", "::1"]);
    return a.protocol === b.protocol && a.port === b.port && loopback.has(a.hostname) && loopback.has(b.hostname);
  } catch {
    return false;
  }
}

async function scimApi(request: Request, url: URL): Promise<Response> {
  const store = await storeFor(deploymentStage());
  const service = new Service(store);
  try {
    const { tenantId } = service.scimTenant(request.headers.get("authorization"));
    const base = `${requestOrigin(request)}/api/scim/v2`;
    const path = url.pathname.replace(/\/$/, "") || "/api/scim/v2";
    if (request.method === "GET" && (path === "/api/scim/v2" || path === "/api/scim/v2/ServiceProviderConfig")) return json(serviceProviderConfig());
    if (request.method === "GET" && path === "/api/scim/v2/Schemas") return json(scimSchemas());
    if (request.method === "GET" && path === "/api/scim/v2/ResourceTypes") return json(scimResourceTypes(base));
    const userMatch = path.match(/^\/api\/scim\/v2\/Users(?:\/([^/]+))?$/);
    if (userMatch) {
      const id = userMatch[1] ? decodeURIComponent(userMatch[1]) : "";
      if (request.method === "GET" && !id) return json(scimList(service.scimUsers(tenantId), Number(url.searchParams.get("startIndex") || 1), Number(url.searchParams.get("count") || 100)));
      if (request.method === "GET" && id) {
        const user = service.scimUsers(tenantId).find((row) => row.id === id);
        return user ? json(user) : json({ error: "Not found." }, 404);
      }
      const body = request.method === "GET" ? {} : await readJson(request);
      if (request.method === "POST" && !id) return json(service.saveScimUser(tenantId, body), 201);
      if ((request.method === "PUT" || request.method === "PATCH") && id) return json(request.method === "PATCH" ? service.patchScimUser(tenantId, id, body) : service.saveScimUser(tenantId, body, id));
      if (request.method === "DELETE" && id) return json(service.deleteScimUser(tenantId, id));
    }
    const groupMatch = path.match(/^\/api\/scim\/v2\/Groups(?:\/([^/]+))?$/);
    if (groupMatch) {
      const id = groupMatch[1] ? decodeURIComponent(groupMatch[1]) : "";
      if (request.method === "GET" && !id) return json(scimList(service.scimGroups(tenantId), Number(url.searchParams.get("startIndex") || 1), Number(url.searchParams.get("count") || 100)));
      if (request.method === "GET" && id) {
        const group = service.scimGroups(tenantId).find((row) => row.id === id);
        return group ? json(group) : json({ error: "Not found." }, 404);
      }
      const body = request.method === "GET" ? {} : await readJson(request);
      if (request.method === "POST" && !id) return json(service.saveScimGroup(tenantId, body), 201);
      if ((request.method === "PUT" || request.method === "PATCH") && id) return json(request.method === "PATCH" ? service.patchScimGroup(tenantId, id, body) : service.saveScimGroup(tenantId, body, id));
      if (request.method === "DELETE" && id) return json(service.deleteScimGroup(tenantId, id));
    }
    return json({ error: "Not found." }, 404);
  } catch (error) {
    const status = error instanceof ServiceError ? error.status : 400;
    return json({ schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], detail: error instanceof Error ? error.message : "SCIM request failed.", status: String(status) }, status);
  }
}

function requestOrigin(request: Request): string {
  const url = new URL(request.url);
  const host = request.headers.get("x-forwarded-host") || request.headers.get("host") || url.host;
  const proto = request.headers.get("x-forwarded-proto") || url.protocol.replace(":", "") || "http";
  return `${proto}://${host}`;
}

const FORM_FALLBACK: Record<string, string> = {
  "/api/v1/siem/test": "/connectors",
  "/api/v1/siem/retry": "/connectors",
  "/api/v1/siem/destinations": "/connectors",
  "/api/v1/siem/destinations/delete": "/connectors",
  "/api/v1/connectors/ad": "/connectors",
  "/api/v1/setup/download": "/setup",
  "/api/v1/tokens/revoke": "/setup",
  "/api/v1/grants/approve": "/access",
  "/api/v1/grants/deny": "/access",
  "/api/v1/grants/revoke": "/access",
  "/api/v1/users/role": "/users",
  "/api/v1/grants/issue": "/devices",
  "/api/v1/policies": "/policies",
  "/api/v1/policies/archive": "/policies",
  "/api/v1/policies/save": "/policies",
  "/api/v1/policies/template": "/policies",
  "/api/v1/quick/policy": "/policies",
  "/api/v1/quick/device": "/devices",
  "/api/v1/quick/endpoint": "/endpoints",
  "/api/v1/endpoints/update": "/endpoints",
  "/api/v1/updates/policy": "/setup",
  "/api/v1/auth/entra/start": "/",
};

function safeBackUrl(request: Request): URL {
  const origin = requestOrigin(request);
  const path = new URL(request.url).pathname;
  const fallback = new URL(FORM_FALLBACK[path] || "/", origin);
  const referer = request.headers.get("referer") || request.headers.get("referrer") || "";
  if (!referer) return fallback;
  try {
    const url = new URL(referer);
    if (!sameBrowserOrigin(url.origin, origin) && !sameBrowserOrigin(url.origin, new URL(request.url).origin)) return fallback;
    url.searchParams.delete("error");
    return url;
  } catch {
    return fallback;
  }
}

function fail(request: Request, status: number, message: string, extra?: Record<string, unknown>): Response {
  if (!wantsBrowserPage(request)) return json({ error: message, ...extra }, status);
  const back = safeBackUrl(request);
  back.searchParams.set("error", message);
  return new Response(null, { status: 303, headers: { location: `${back.pathname}${back.search}`, "cache-control": "private, no-store" } });
}

function done(request: Request, path: string, payload: unknown, extra?: Record<string, string>): Response {
  if (wantsJson(request)) return json(payload, 200, extra);
  const headers = new Headers({ location: path, "cache-control": "private, no-store" });
  if (extra) for (const [key, value] of Object.entries(extra)) headers.append(key, value);
  return new Response(null, { status: 303, headers });
}

function json(body: unknown, status = 200, extra?: Record<string, string>): Response {
  const headers = new Headers({ "content-type": "application/json; charset=utf-8", "cache-control": "private, no-store" });
  if (extra) for (const [key, value] of Object.entries(extra)) headers.append(key, value);
  return new Response(JSON.stringify(body), { status, headers });
}

function file(body: string | Buffer, type: string, filename: string): Response {
  const bytes = typeof body === "string" ? Buffer.from(body) : body;
  return new Response(new Uint8Array(bytes), {
    status: 200,
    headers: {
      "content-type": type,
      "content-disposition": `attachment; filename="${filename}"`,
      "cache-control": "private, no-store",
    },
  });
}

export function consoleExtras(store: Store, tenantId: string) {
  return { grants: tenantId ? accessList(store, tenantId) : [], entraConfigured: entraConfigured() };
}
