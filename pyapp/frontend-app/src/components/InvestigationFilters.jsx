const PAGE_SIZES = [25, 50, 100];
const THREAT_STATES = [
  { value: "all", label: "All Logs" },
  { value: "threat", label: "Threats" },
  { value: "non-threat", label: "Non-Threats" },
  { value: "under-analyst-feedback", label: "Under Analyst Feedback" },
  { value: "not-a-log", label: "Not A Log" }
];
const SEVERITIES = ["", "Low", "Medium", "High", "Critical"];

export default function InvestigationFilters({ filters, runOptions, onChange, onRefresh, onReset }) {
  return (
    <section className="panel filter-panel">
      <div className="panel-header">
        <h2>Investigation Filters</h2>
        <span>Run, severity, memory state, and search</span>
      </div>
      <div className="filter-grid investigation-grid">
        <div className="filter-field">
          <label htmlFor="filter-file">File Run</label>
          <select
            id="filter-file"
            value={String(filters.runId || "")}
            onChange={(event) => onChange({ ...filters, runId: event.target.value ? Number(event.target.value) : "" })}
          >
            <option value="">All runs</option>
            {runOptions.map((item) => (
              <option key={item.id} value={item.id}>
                {item.label}
              </option>
            ))}
          </select>
        </div>
        <div className="filter-field">
          <label htmlFor="filter-state">Threat State</label>
          <select
            id="filter-state"
            value={filters.threatState}
            onChange={(event) => onChange({ ...filters, threatState: event.target.value })}
          >
            {THREAT_STATES.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
        </div>
        <div className="filter-field">
          <label htmlFor="filter-severity">Severity</label>
          <select
            id="filter-severity"
            value={filters.severity}
            onChange={(event) => onChange({ ...filters, severity: event.target.value })}
          >
            {SEVERITIES.map((item) => (
              <option key={item || "all"} value={item}>
                {item || "All severities"}
              </option>
            ))}
          </select>
        </div>
        <div className="filter-field">
          <label htmlFor="filter-threat-type">Threat Type</label>
          <input
            id="filter-threat-type"
            type="text"
            value={filters.threatType || ""}
            onChange={(event) => onChange({ ...filters, threatType: event.target.value })}
            placeholder="SQL Injection, XSS, Path Traversal"
          />
        </div>
        <div className="filter-field">
          <label htmlFor="filter-page-size">Rows</label>
          <select
            id="filter-page-size"
            value={String(filters.pageSize)}
            onChange={(event) => onChange({ ...filters, pageSize: Number(event.target.value) })}
          >
            {PAGE_SIZES.map((item) => (
              <option key={item} value={item}>
                {item} rows
              </option>
            ))}
          </select>
        </div>
        <div className="filter-field investigation-search">
          <label htmlFor="filter-search">Search</label>
          <input
            id="filter-search"
            type="text"
            value={filters.search}
            onChange={(event) => onChange({ ...filters, search: event.target.value })}
            placeholder="IP, endpoint, run, threat, or re:pattern"
          />
          <p className="search-help">
            Use plain text or regex with <code>re:pattern</code> or <code>re:/pattern/i</code>.
          </p>
        </div>
      </div>
      <div className="filter-actions">
        <button type="button" className="primary-action" onClick={onRefresh}>
          Refresh
        </button>
        <button type="button" className="secondary-action" onClick={onReset}>
          Clear
        </button>
      </div>
    </section>
  );
}
