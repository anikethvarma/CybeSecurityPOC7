function confidenceLabel(value) {
  return `${Math.round((value || 0) * 100)}%`;
}

function severityClass(severity) {
  return `severity-chip severity-${(severity || "medium").toLowerCase()}`;
}

export default function LiveThreatFeed({ findings, selectedId, onSelect }) {
  if (!findings.length) {
    return <div className="empty-state">No active threats match the current filters.</div>;
  }

  return (
    <div className="queue-table">
      <div className="queue-head">
        <span>Threat</span>
        <span>Asset</span>
        <span>Service</span>
        <span>Confidence</span>
      </div>
      <div className="queue-body">
        {findings.map((finding) => (
          <button
            key={finding.id ?? `${finding.timestamp}-${finding.endpoint}`}
            type="button"
            className={`queue-row ${selectedId === finding.id ? "is-selected" : ""}`}
            onClick={() => onSelect(finding.id)}
          >
            <div className="queue-primary">
              <span className={severityClass(finding.severity)}>{finding.severity || "Medium"}</span>
              <div>
                <strong>{finding.threat_type}</strong>
                <p>{finding.endpoint}</p>
              </div>
            </div>
            <div className="queue-cell">
              <strong>{finding.source_ip || "unknown"}</strong>
              <p>{finding.timestamp}</p>
            </div>
            <div className="queue-cell">
              <strong>{finding.service_name || "edge-gateway"}</strong>
              <p>{finding.detection_source || "hybrid"}</p>
            </div>
            <div className="queue-confidence">
              <strong>{confidenceLabel(finding.confidence)}</strong>
              <div className="confidence-bar">
                <div className="confidence-fill" style={{ width: `${Math.max(8, Math.round((finding.confidence || 0) * 100))}%` }} />
              </div>
            </div>
          </button>
        ))}
      </div>
    </div>
  );
}
