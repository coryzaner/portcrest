import { EndpointsScreen } from "./screen";

export default async function EndpointsPage({ searchParams }: { searchParams: Promise<{ open?: string; archived?: string; status?: string }> }) {
  const query = await searchParams;
  return <EndpointsScreen heading="Endpoints" lede="Computers running the agent, the policy they have applied, and whether a sync is waiting." open={query.open} showHidden={query.archived === "1"} behindOnly={query.status === "behind"} />;
}
