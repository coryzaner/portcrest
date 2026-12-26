import { EndpointsScreen } from "./screen";

export default async function EndpointsPage({ searchParams }: { searchParams: Promise<{ open?: string; archived?: string }> }) {
  const query = await searchParams;
  return <EndpointsScreen heading="Endpoints" lede="Computers running the agent, the policy they have applied, and whether a sync is waiting." open={query.open} showHidden={query.archived === "1"} />;
}
