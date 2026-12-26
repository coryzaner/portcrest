import assert from "node:assert/strict";
import test from "node:test";
import { Service } from "../src/service.js";
import { memoryDemo } from "../src/store.js";

const admin = { label: "Admin", kind: "person" as const, memberId: "user:admin", email: "admin@example.com", stage: "preview" as const, role: "admin" as const };
const approver = { label: "Approver", kind: "person" as const, memberId: "user:approver", email: "approver@example.com", stage: "preview" as const, role: "approver" as const };
const manager = { label: "Manager", kind: "person" as const, memberId: "user:manager", email: "manager@example.com", stage: "preview" as const, role: "manager" as const };
const requester = { label: "Lab User", kind: "person" as const, memberId: "oid-requester", email: "lab@example.com", stage: "preview" as const, role: "requester" as const };

test("approvals queue shows security-routed pending requests to tenant admins and approvers", () => {
  const store = memoryDemo();
  const pending = store.getGrant("gr_pending");
  assert.ok(pending);
  pending.approvalRoute = "security";
  pending.routeNote = "Routed to security approvers";
  pending.managerUpn = "";
  pending.managerObjectId = "";
  store.updateGrant(pending);

  const service = new Service(store);
  const adminRows = service.approvalsMine("ten_northwind", admin);
  const approverRows = service.approvalsMine("ten_northwind", approver);
  assert.equal(adminRows.some((row) => row.id === "gr_pending" && row.routeNote === "Routed to security approvers"), true);
  assert.equal(approverRows.some((row) => row.id === "gr_pending"), true);

  const managerRows = service.approvalsMine("ten_northwind", manager);
  assert.equal(managerRows.some((row) => row.id === "gr_pending"), false);

  const requesterRows = service.approvalsMine("ten_northwind", requester);
  assert.equal(requesterRows.some((row) => row.id === "gr_pending"), false);

  const otherTenant = service.approvalsMine("ten_lab", admin);
  assert.equal(otherTenant.some((row) => row.id === "gr_pending"), false);
});

test("approvals queue still lists manager-assigned requests for that manager", () => {
  const store = memoryDemo();
  const pending = store.getGrant("gr_pending");
  assert.ok(pending);
  pending.approvalRoute = "manager";
  pending.managerUpn = "manager@example.com";
  pending.routeNote = "Routed to manager@example.com";
  store.updateGrant(pending);

  const service = new Service(store);
  const rows = service.approvalsMine("ten_northwind", manager);
  assert.equal(rows.some((row) => row.id === "gr_pending"), true);
});
