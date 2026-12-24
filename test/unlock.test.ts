import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canonical } from "../src/canonical.js";
import { publicKeyRaw, verifyBytes } from "../src/signing.js";
import { issueToken, verifyToken } from "../src/unlock.js";

const binding = {
  endpointId: "ep_test",
  subjectUpn: "user@example.com",
  subjectSid: "S-1-5-21-1",
  vendorId: "1a2b",
  productId: "1001",
  serial: "OK-1",
  className: "storage",
};

test("an offline token verifies and rejects tampering, expiry, and the wrong person", () => {
  const exp = 2_000_000_000;
  const token = issueToken({ ...binding, exp, nonce: "nonce-1" });
  const now = exp - 10;
  const checked = verifyToken(publicKeyRaw(), binding, token, now);
  assert.equal(checked.ok, true);
  if (checked.ok) assert.equal(checked.nonce, "nonce-1");
  const flipped = `${token.slice(0, -4)}aaaa`;
  assert.equal(verifyToken(publicKeyRaw(), binding, flipped, now).ok, false);
  assert.equal(verifyToken(publicKeyRaw(), binding, token, exp + 5).ok, false);
  assert.equal(verifyToken(publicKeyRaw(), { ...binding, serial: "OTHER" }, token, now).ok, false);
  assert.equal(verifyToken(publicKeyRaw(), { ...binding, subjectUpn: "other@example.com" }, token, now).ok, false);
  assert.equal(verifyToken(publicKeyRaw(), { ...binding, endpointId: "ep_other" }, token, now).ok, false);
});

test("a token signed by another key is rejected", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const payload = Buffer.from(JSON.stringify({ v: 1, endpointId: "ep_test", exp: 2_000_000_000, nonce: "x" }));
  const token = `v1.${payload.toString("base64url")}.${sign(null, payload, privateKey).toString("base64url")}`;
  assert.equal(verifyToken(publicKeyRaw(), binding, token, 1_900_000_000).ok, false);
});

test("the frozen token matches the canonical payload the agent verifies", () => {
  const vector = JSON.parse(readFileSync(new URL("../testdata/unlock-ed25519.json", import.meta.url), "utf8")) as { publicKey: string; token: string; exp: number; payload: string };
  const payload = canonical({ v: 1, endpointId: "ep_test", subjectUpn: "user@example.com", subjectSid: "S-1-5-21-1", vendorId: "1a2b", productId: "1001", serial: "OK-1", className: "storage", exp: vector.exp, nonce: "nonce-1" });
  assert.equal(payload, vector.payload);
  const signature = Buffer.from(vector.token.split(".")[2], "base64url");
  assert.equal(verifyBytes(vector.payload, signature, Buffer.from(vector.publicKey, "base64")), true);
  const checked = verifyToken(Buffer.from(vector.publicKey, "base64"), binding, vector.token, vector.exp - 10);
  assert.equal(checked.ok, true);
  assert.equal(verifyToken(Buffer.from(vector.publicKey, "base64"), binding, vector.token, vector.exp + 5).ok, false);
});
