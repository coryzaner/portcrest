import Link from "next/link";

export function DashboardKpis({
  activeEndpoints,
  agentsBehind,
  latestVersion,
  pendingJit,
  activeJit,
}: {
  activeEndpoints: number;
  agentsBehind: number;
  latestVersion: string;
  pendingJit: number;
  activeJit: number;
}) {
  return (
    <section className="grid stats">
      <Link className="card stat stat-link" href="/endpoints">
        <strong>{activeEndpoints}</strong>
        <span>Active endpoints</span>
        <span className="stat-cue" aria-hidden="true">→</span>
      </Link>
      <Link className="card stat stat-link" href="/endpoints?status=behind">
        <strong>{agentsBehind}</strong>
        <span>Agents behind {latestVersion}</span>
        <span className="stat-cue" aria-hidden="true">→</span>
      </Link>
      <Link className="card stat stat-link" href="/approvals">
        <strong>{pendingJit}</strong>
        <span>Pending JIT grants</span>
        <span className="stat-cue" aria-hidden="true">→</span>
      </Link>
      <Link className="card stat stat-link" href="/access">
        <strong>{activeJit}</strong>
        <span>Active JIT grants</span>
        <span className="stat-cue" aria-hidden="true">→</span>
      </Link>
    </section>
  );
}
