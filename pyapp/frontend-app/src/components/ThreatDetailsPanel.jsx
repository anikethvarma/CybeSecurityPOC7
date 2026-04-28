function severityClass(severity) {
  return `severity-chip severity-${(severity || "medium").toLowerCase()}`;
}

function splitAction(value) {
  return String(value || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export default function ThreatDetailsPanel({ threat }) {
  if (!threat) {
    return <div className="empty-state">Select a finding to inspect incident context, evidence, and containment guidance.</div>;
  }

  const actions = splitAction(threat.recommended_action);

  return (
    <div className="detail-stack">
      <div className="detail-hero">
        <div className="detail-hero-top">
          <span className={severityClass(threat.severity)}>{threat.severity || "Medium"}</span>
          <span className="mono-pill">{threat.detection_source || "hybrid"}</span>
        </div>
        <strong>{threat.threat_type}</strong>
        <p>{threat.explanation}</p>
      </div>

      <div className="detail-grid">
        <article className="detail-card">
          <span>Endpoint</span>
          <strong>{threat.endpoint}</strong>
        </article>
        <article className="detail-card">
          <span>Source IP</span>
          <strong>{threat.source_ip || "unknown"}</strong>
        </article>
        <article className="detail-card">
          <span>Service</span>
          <strong>{threat.service_name || "edge-gateway"}</strong>
        </article>
        <article className="detail-card">
          <span>Confidence</span>
          <strong>{Math.round((threat.confidence || 0) * 100)}%</strong>
        </article>
        <article className="detail-card">
          <span>Observed</span>
          <strong>{threat.timestamp}</strong>
        </article>
        <article className="detail-card">
          <span>Template Hash</span>
          <strong>{threat.template_hash || "n/a"}</strong>
        </article>
        <article className="detail-card">
          <span>Source File</span>
          <strong>{threat.source_file || "live-stream"}</strong>
        </article>
      </div>

      <article className="detail-section">
        <h3>Evidence Set</h3>
        <div className="chip-wrap">
          {(threat.evidence || []).map((item) => (
            <span key={item} className="evidence-chip">
              {item}
            </span>
          ))}
        </div>
      </article>

      <article className="detail-section">
        <h3>Recommended Response</h3>
        {actions.length ? (
          <div className="action-list">
            {actions.map((action) => (
              <div key={action} className="action-row">
                <span className="action-marker" />
                <p>{action}</p>
              </div>
            ))}
          </div>
        ) : (
          <p className="muted-copy">{threat.recommended_action}</p>
        )}
      </article>
    </div>
  );
}
