function severityTone(item) {
  if (item.is_threat) {
    return "timeline-row is-threat";
  }
  return "timeline-row";
}

export default function IncidentTimeline({ items, selectedId, selectedEventId, onSelect }) {
  if (!items.length) {
    return <div className="empty-state">No timeline events are available for the current filters.</div>;
  }

  return (
    <div className="timeline-table">
      <div className="timeline-head">
        <span>Endpoint</span>
        <span>Threat</span>
        <span>Source</span>
        <span>Status</span>
        <span>Observed</span>
      </div>
      <div className="timeline-body">
        {items.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`${severityTone(item)} ${selectedId === item.detection_id || selectedEventId === item.id ? "is-selected" : ""}`}
            onClick={() => onSelect?.(item)}
          >
            <div className="timeline-cell">
              <strong>{item.endpoint}</strong>
              <p>{item.service_name || "edge-gateway"}</p>
            </div>
            <div className="timeline-cell">
              <strong>{item.threat_type || "Clean event"}</strong>
              <p>{item.template_hash || "no-template"}</p>
            </div>
            <div className="timeline-cell">
              <strong>{item.source_ip || "unknown"}</strong>
              <p>{item.is_threat ? "Threat path" : "Normal path"}</p>
            </div>
            <div className="timeline-cell">
              <strong>{item.status_code ?? "n/a"}</strong>
              <p>HTTP status</p>
            </div>
            <div className="timeline-cell">
              <strong>{item.timestamp}</strong>
              <p>Observed time</p>
            </div>
          </button>
        ))}
      </div>
    </div>
  );
}
