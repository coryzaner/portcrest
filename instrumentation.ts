export async function register() {
  if (process.env.NEXT_RUNTIME === "edge") return;
  const { startBackground } = await import("./src/worker.js");
  startBackground();
}
