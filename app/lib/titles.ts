import type { Metadata } from "next";
import { loadConsole, ready } from "./context";
import { pageTitle } from "../../src/page-title";

export async function consoleMetadata(page: string): Promise<Metadata> {
  const ctx = await loadConsole();
  const organization = ready(ctx) ? ctx.tenant.name : "PortCrest";
  return { title: pageTitle(page, organization) };
}
