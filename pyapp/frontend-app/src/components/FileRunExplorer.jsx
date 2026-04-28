import { useMemo, useState } from "react";

function basename(path) {
  return String(path || "")
    .split(/[\\/]/)
    .filter(Boolean)
    .pop() || "unknown-file";
}

function formatWhen(value) {
  if (!value) {
    return "in progress";
  }
  return String(value);
}

export default function FileRunExplorer({ runs, selectedRunId, onSelectRun, onClear }) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");

  const filteredRuns = useMemo(() => {
    const lowered = query.trim().toLowerCase();
    return runs.filter((run) => {
      const matchesStatus = statusFilter === "all" ? true : String(run.status || "").toLowerCase() === statusFilter;
      if (!matchesStatus) {
        return false;
      }
      if (!lowered) {
        return true;
      }
      const haystack = [basename(run.source_file), run.source_file || "", String(run.id || ""), run.run_key || "", run.status || ""]
        .join(" ")
        .toLowerCase();
      return haystack.includes(lowered);
    });
  }, [query, runs, statusFilter]);

  if (!runs.length) {
    return <div className="empty-state">No ingested files are available yet.</div>;
  }

  return (
    <section className="panel file-panel">
      <div className="panel-header">
        <h2>File Explorer</h2>
        <span>{filteredRuns.length} of {runs.length} run views</span>
      </div>
      <div className="filter-grid file-filter-grid">
        <div className="filter-field">
          <label htmlFor="file-run-search">Search Runs</label>
          <input
            id="file-run-search"
            type="text"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Filename, run id, status"
          />
        </div>
        <div className="filter-field">
          <label htmlFor="file-run-status">Status</label>
          <select id="file-run-status" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value="all">Completed and failed</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
          </select>
        </div>
      </div>
      <div className="filter-actions compact-actions">
        <button type="button" className="secondary-action" onClick={onClear}>
          Clear File Scope
        </button>
      </div>
      <div className="file-table">
        <div className="file-head">
          <span>File</span>
          <span>Status</span>
          <span>Logs</span>
          <span>Threats</span>
          <span>Completed</span>
        </div>
        <div className="file-body">
          {filteredRuns.map((run) => (
            <button
              key={run.id}
              type="button"
              className={`file-row ${selectedRunId === run.id ? "is-selected" : ""}`}
              onClick={() => onSelectRun?.(run)}
            >
              <div className="file-primary">
                <strong>{basename(run.source_file)}</strong>
                <p>{run.source_file}</p>
              </div>
              <div className="file-cell">
                <strong>{run.status || "unknown"}</strong>
                <p>run #{run.id} | {run.run_key || "no-key"}</p>
              </div>
              <div className="file-cell">
                <strong>{run.processed_events ?? 0}</strong>
                <p>events</p>
              </div>
              <div className="file-cell">
                <strong>{run.detections ?? 0}</strong>
                <p>threats</p>
              </div>
              <div className="file-cell">
                <strong>{formatWhen(run.finished_at || run.started_at)}</strong>
                <p>{selectedRunId === run.id ? "active scope" : "click to inspect"}</p>
              </div>
            </button>
          ))}
          {!filteredRuns.length ? <div className="empty-state compact">No runs match the current file filters.</div> : null}
        </div>
      </div>
    </section>
  );
}
