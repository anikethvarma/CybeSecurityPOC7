export default function SearchFilters({ filters, threatOptions, onChange, onRefresh, onReset }) {
  return (
    <section className="panel filter-panel">
      <div className="panel-header">
        <h2>Query Console</h2>
        <span>Scope the investigation surface</span>
      </div>
      <div className="filter-grid">
        <div className="filter-field">
          <label htmlFor="source-ip">Source IP</label>
          <input
            id="source-ip"
            type="text"
            value={filters.ip}
            onChange={(event) => onChange({ ...filters, ip: event.target.value })}
            placeholder="10.0.0.9"
          />
        </div>
        <div className="filter-field">
          <label htmlFor="endpoint">Endpoint</label>
          <input
            id="endpoint"
            type="text"
            value={filters.endpoint}
            onChange={(event) => onChange({ ...filters, endpoint: event.target.value })}
            placeholder="/download"
          />
        </div>
        <div className="filter-field">
          <label htmlFor="threat-type">Threat Type</label>
          <select
            id="threat-type"
            value={filters.threatType}
            onChange={(event) => onChange({ ...filters, threatType: event.target.value })}
          >
            <option value="">All threat types</option>
            {threatOptions.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </div>
        <div className="filter-field">
          <label htmlFor="source-file">Source File</label>
          <input
            id="source-file"
            type="text"
            value={filters.sourceFile}
            onChange={(event) => onChange({ ...filters, sourceFile: event.target.value })}
            placeholder="data/input/testingLogs.csv"
          />
        </div>
      </div>

      <div className="filter-actions">
        <button type="button" className="primary-action" onClick={onRefresh}>
          Refresh Snapshot
        </button>
        <button type="button" className="secondary-action" onClick={onReset}>
          Clear Filters
        </button>
      </div>
    </section>
  );
}
