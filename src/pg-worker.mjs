import { parentPort } from "node:worker_threads";
import pg from "pg";

function sslFor(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return undefined;
  }
  const mode = (parsed.searchParams.get("sslmode") || "").toLowerCase();
  if (!mode || mode === "disable") return false;
  return { rejectUnauthorized: mode === "verify-full" || mode === "verify-ca" };
}

function sanitize(error) {
  const message = error instanceof Error ? error.message : "database error";
  return message.replace(/postgres(?:ql)?:\/\/[^@\s]+@/gi, "postgres://***@").slice(0, 240);
}

parentPort.on("message", (init) => {
  const url = String(init.connectionString || "");
  const port = init.port;
  const signal = init.signal;
  if (!url.startsWith("postgres://") && !url.startsWith("postgresql://")) {
    port.postMessage({ id: 0, error: "The database URL must start with postgres://." });
    Atomics.store(signal, 0, 1);
    Atomics.notify(signal, 0);
    return;
  }
  const pool = new pg.Pool({
    connectionString: url,
    max: 4,
    connectionTimeoutMillis: 10000,
    ssl: sslFor(url) ?? false,
  });
  pool.on("error", () => undefined);
  port.on("message", async (msg) => {
    try {
      const result = await pool.query(msg.sql, msg.params || []);
      port.postMessage({ id: msg.id, rows: result.rows });
    } catch (error) {
      port.postMessage({ id: msg.id, error: sanitize(error) });
    } finally {
      Atomics.store(signal, 0, 1);
      Atomics.notify(signal, 0);
    }
  });
});
