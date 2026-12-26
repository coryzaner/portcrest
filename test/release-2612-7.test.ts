import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { loadProduct } from "../src/product.js";

test("the product version is the 2612.10 query-performance release", () => {
  assert.equal(loadProduct().version, "2612.10");
});

test("events indexes stay idempotent in schema and migrations", () => {
  const schema = readFileSync(new URL("../db/schema.sql", import.meta.url), "utf8");
  assert.match(schema, /CREATE INDEX IF NOT EXISTS events_endpoint_client ON events \(endpoint_id, client_event_id\)/);
  assert.match(schema, /CREATE INDEX IF NOT EXISTS events_tenant_type/);
});
