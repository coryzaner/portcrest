import "pg";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { MessageChannel, Worker, receiveMessageOnPort } from "node:worker_threads";

export type PgSync = {
  query<T = unknown>(sql: string, params?: unknown[]): T[];
  exec(sql: string): void;
};

export function openPgSync(connectionString: string): PgSync {
  const signal = new Int32Array(new SharedArrayBuffer(4));
  const channel = new MessageChannel();
  const worker = new Worker(workerPath());
  worker.unref();
  worker.postMessage({ connectionString, port: channel.port2, signal }, [channel.port2]);
  const port = channel.port1;
  let nextId = 0;
  function call(sql: string, params: unknown[] = []): unknown[] {
    const id = ++nextId;
    port.postMessage({ id, sql, params });
    const deadline = Date.now() + 20_000;
    while (Date.now() < deadline) {
      const received = receiveMessageOnPort(port);
      if (received) {
        const body = received.message as { id: number; error?: string; rows?: unknown[] };
        if (body.id !== id) continue;
        if (body.error) throw new Error(body.error);
        return body.rows || [];
      }
      Atomics.store(signal, 0, 0);
      Atomics.wait(signal, 0, 0, 200);
    }
    throw new Error("The database did not answer in time.");
  }
  return {
    query(sql, params) { return call(sql, params) as never; },
    exec(sql) { call(sql); },
  };
}

function existing(candidates: string[], missing: string): string {
  const found = candidates.filter(Boolean).find((candidate) => existsSync(candidate));
  if (!found) throw new Error(missing);
  return found;
}

function workerPath(): string {
  return existing([
    process.env.USBC_PG_WORKER || "",
    path.join(process.cwd(), "src/pg-worker.mjs"),
  ], "The database worker is missing from the server image.");
}

export function schemaSql(): string {
  const found = existing([path.join(process.cwd(), "db/schema.sql")], "db/schema.sql is missing from the server image.");
  return readFileSync(found, "utf8");
}
