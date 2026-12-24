import { agentGatewayPath, handle } from "../../../../src/http";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

async function dispatch(request: Request) {
  const path = new URL(request.url).pathname;
  if (agentGatewayPath(path)) {
    return Response.json({ error: "Agents connect through the certificate gateway." }, { status: 404 });
  }
  return handle(request);
}

export const GET = dispatch;
export const POST = dispatch;
export const PUT = dispatch;
export const DELETE = dispatch;
