import { handle } from "../../../../../src/http";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

async function dispatch(request: Request) {
  return handle(request);
}

export const GET = dispatch;
export const POST = dispatch;
export const PUT = dispatch;
export const PATCH = dispatch;
export const DELETE = dispatch;
