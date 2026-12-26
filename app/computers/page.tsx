import { EndpointsScreen } from "../endpoints/screen";

export default async function ComputersPage({ searchParams }: { searchParams: Promise<{ open?: string; archived?: string }> }) {
  const query = await searchParams;
  return <EndpointsScreen heading="Endpoints" lede="Each computer runs the agent and reports USB activity back here." open={query.open} showHidden={query.archived === "1"} listPath="/computers" />;
}
