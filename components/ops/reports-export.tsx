export function ReportsExportBar({ query, tenantId }: { query: string; tenantId: string }) {
  const tenant = encodeURIComponent(tenantId);
  return (
    <div className="export-bar">
      <a className="button" href={`/api/v1/reports.csv?${query}`}>Export CSV</a>
      <details className="menu">
        <summary className="button ghost">More exports</summary>
        <div className="menu-panel">
          <a href={`/api/v1/reports.pdf?${query}`}>Report PDF</a>
          <a href={`/api/v1/evidence.csv?${query}`}>Evidence CSV</a>
          <a href={`/api/v1/evidence.pdf?${query}`}>Evidence PDF</a>
          <a href={`/api/v1/evidence/pack.json?${query}`}>Evidence pack JSON</a>
          <a href={`/api/v1/evidence/pack.pdf?${query}`}>Evidence pack PDF</a>
          <a href={`/api/v1/forensics.csv?tenant=${tenant}`}>File forensics CSV</a>
        </div>
      </details>
      <details className="menu">
        <summary className="button ghost">Related reports</summary>
        <div className="menu-panel">
          <a href="/scans">AV scans</a>
          <a href="/insights">Usage insights</a>
          <a href="/dlp">DLP events</a>
          <a href="/reports/coverage">Coverage</a>
          <a href="/reports/device-types">Device types</a>
        </div>
      </details>
    </div>
  );
}
