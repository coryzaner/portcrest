import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type Product = { id: string; name: string; vendor: string; version: string };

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
  return JSON.parse(readFileSync(file, "utf8")) as Product;
}
