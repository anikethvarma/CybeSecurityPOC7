function StatCard({ label, value, note }) {
  return (
    <article className="detail-card">
      <span>{label}</span>
      <strong>{value}</strong>
      <p>{note}</p>
    </article>
  );
}

export default function SettingsWorkspace({ settingsState, busy, onCleanup, onBootstrapThreatMemory }) {
  const runtime = settingsState?.runtime?.effective || settingsState?.runtime?.stored || {};
  const storage = settingsState?.storage || {};
  const fileCounts = storage.files || {};
  const paths = storage.paths || {};
  const runtimeEndpoint = runtime.ollama_endpoint || runtime.llm_endpoint || "Loading...";
  const reasoningModel = runtime.ollama_model || runtime.llm_model || "Loading...";
  const embeddingModel = runtime.embedding_model || "Loading...";

  return (
    <div className="settings-workspace">
      <section className="panel">
        <div className="panel-header">
          <h2>Runtime</h2>
          <span>Current memory-first inference settings</span>
        </div>
        <div className="detail-grid compact-grid">
          <StatCard label="Ollama Endpoint" value={runtimeEndpoint} note="Local on-prem inference endpoint" />
          <StatCard label="Reasoning Model" value={reasoningModel} note="Used only for gated structured reasoning" />
          <StatCard label="Embedding Model" value={embeddingModel} note="Used for log and memory embeddings" />
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2>Storage</h2>
          <span>Files, runs, and memory inventory</span>
        </div>
      <div className="detail-grid compact-grid">
        <StatCard label="Runs" value={storage.runs || 0} note="Recorded file and API analysis runs" />
        <StatCard label="Events" value={storage.events || 0} note="All processed logs in the incident store" />
        <StatCard label="Threats" value={storage.threats || 0} note="Final threat-classified logs" />
        <StatCard label="Under Review" value={storage.under_review || 0} note="Logs waiting for analyst confirmation" />
        <StatCard label="Not A Log" value={storage.not_a_log || 0} note="Ignored or irrelevant lines" />
        <StatCard
          label="Log Embeddings"
          value={storage.log_memory_items || storage.embeddings || storage.pattern_embeddings || 0}
          note="Unified embeddings for analyzed logs"
        />
        <StatCard
          label="Threat Rule Catalog"
          value={storage.pattern_embeddings || storage.catalog_rules || 0}
          note="Stored regex rules, gates, and rule metadata"
        />
        <StatCard
          label="Analyst Reviewed Logs"
          value={storage.reviewed_memory_items || 0}
          note="Confirmed examples that tune future matches"
        />
        <StatCard
          label="Incident Episodes"
          value={storage.incident_episode_items || 0}
          note="Sequence context for repeated attack behavior"
        />
      </div>
      <div className="filter-actions">
        <button type="button" className="primary-action" disabled={busy} onClick={() => onBootstrapThreatMemory?.()}>
          Bootstrap Threat Rule Catalog
        </button>
      </div>
    </section>

      <section className="panel">
        <div className="panel-header">
          <h2>File Areas</h2>
          <span>Managed cleanup targets</span>
        </div>
        <div className="detail-grid compact-grid">
          <StatCard label="Input Files" value={fileCounts.input || 0} note={paths.input || "n/a"} />
          <StatCard label="Processed Files" value={fileCounts.processed || 0} note={paths.processed || "n/a"} />
          <StatCard label="Failed Files" value={fileCounts.failed || 0} note={paths.failed || "n/a"} />
          <StatCard label="Output Files" value={fileCounts.output || 0} note={paths.output || "n/a"} />
        </div>
        <div className="filter-actions">
          <button type="button" className="secondary-action" disabled={busy} onClick={() => onCleanup("files-only")}>
            Delete Files Only
          </button>
          <button type="button" className="secondary-action danger-action" disabled={busy} onClick={() => onCleanup("memory-only")}>
            Delete Memory Only
          </button>
          <button type="button" className="primary-action danger-action" disabled={busy} onClick={() => onCleanup("files-and-memory")}>
            Delete Files + Memory
          </button>
        </div>
      </section>
    </div>
  );
}
