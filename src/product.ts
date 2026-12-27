import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type Product = { id: string; name: string; vendor: string; version: string };

/** User-facing YYMM.N string. npm keeps three-part semver (`2612.14.0`). */
export function displayVersion(raw: string): string {
  const version = raw.trim();
  const yymm = version.match(/^(\d{4}\.\d+)\.0(?:\.0)?$/);
  return yymm ? yymm[1] : version;
}

export function loadProduct(): Product {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.join(here, "../config/product.json"),
    path.join(here, "../../config/product.json"),
    path.join(process.cwd(), "config/product.json"),
  ];
  const file = candidates.find((candidate) => {
    try { readFileSync(candidate); return true; } catch { return false; }
  });
  if (!file) throw new Error("config/product.json is missing.");
  const product = JSON.parse(readFileSync(file, "utf8")) as Product;
  product.version = displayVersion(product.version);
  return product;
}
