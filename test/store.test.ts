import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { databaseUrl, storeMode } from "../src/store.ts";

describe("store mode", () => {
  it("keeps preview off the database", () => {
    assert.equal(storeMode("preview", { DATABASE_URL: "postgres://db", DATA_DIR: "/data" }), "memory");
  });
  it("prefers postgres when a url is set", () => {
    assert.equal(storeMode("production", { DATABASE_URL: "postgres://db", DATA_DIR: "/data" }), "postgres");
  });
  it("uses sqlite only when a data directory is set", () => {
    assert.equal(storeMode("production", { DATA_DIR: "/data" }), "sqlite");
    assert.equal(storeMode("production", {}), "memory");
  });
  it("builds a url from the postgres parts and encodes the password", () => {
    const url = databaseUrl({ PGHOST: "db.example", PGUSER: "usbcadmin", PGPASSWORD: "a/b c", PGDATABASE: "usbcontrol", PGSSLMODE: "verify-full" });
    assert.equal(url, "postgres://usbcadmin:a%2Fb%20c@db.example:5432/usbcontrol?sslmode=verify-full");
  });
});
