import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { displayVersion, loadProduct } from "../src/product.js";

test("package metadata uses three-part semver for the YYMM.N release", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
  const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8")) as { version: string; packages: { "": { version: string } } };
  assert.equal(pkg.version, "2612.11.0");
  assert.equal(lock.version, "2612.11.0");
  assert.equal(lock.packages[""].version, "2612.11.0");
});

test("the console product version is the YYMM.N display string", () => {
  const product = loadProduct();
  const config = JSON.parse(readFileSync(new URL("../config/product.json", import.meta.url), "utf8")) as { version: string };
  assert.equal(product.version, "2612.11");
  assert.equal(displayVersion(config.version), "2612.11");
  assert.equal(displayVersion("2612.11.0"), "2612.11");
  assert.equal(displayVersion("2612.11"), "2612.11");
});
