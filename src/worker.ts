import type { Service } from "./service.js";
import { storeFor } from "./store.js";

let busy = false;
let started = false;

function stage(): "preview" | "production" {
  if (process.env.USBC_STAGE === "production" || process.env.DATABASE_URL || process.env.PGHOST || process.env.DATA_DIR) return "production";
  return "preview";
}

/** One pass of SIEM delivery, approval notices, grant expiry, review clock, and risk revocation. Overlap is skipped. */
export async function runMaintenanceOnce(): Promise<void> {
  if (busy) return;
  busy = true;
  const holder = `worker-${process.pid}-${Date.now()}`;
  try {
    const store = await storeFor(stage());
    if (!store.tryLease("maintenance", holder, 60_000)) return;
    try {
      const { Service } = await import("./service.js");
      const service = new Service(store) as Service;
      await service.maintain();
    } finally {
      store.releaseLease("maintenance", holder);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : "maintenance";
    console.error(message.replace(/postgres(?:ql)?:\/\/[^@\s]+@/gi, "postgres://***@"));
  } finally {
    busy = false;
  }
}

export function startBackground() {
  if (started) return;
  started = true;
  const seconds = Math.max(5, Number(process.env.USBC_SIEM_WORKER_SECONDS || 30) || 30);
  const timer = setInterval(() => { void runMaintenanceOnce(); }, seconds * 1000);
  timer.unref?.();
}
