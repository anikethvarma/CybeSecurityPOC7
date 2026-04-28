export default function PatternReviewPanel({ pattern, busy, onCreateFpTask, onOpenFeedback }) {
  if (!pattern) {
    return (
      <div className="empty-state compact">
        Select a rule from the Threat Rule Catalog to review analyst overrides or create a false-positive repair job.
      </div>
    );
  }

  const override = pattern.analyst_override || {};

  return (
    <div className="pattern-review-card">
      <div className="detail-card">
        <span>Selected Rule</span>
        <strong>{pattern.threat_type || "Unclassified pattern"}</strong>
        <p className="pattern-template expanded">{pattern.template_text}</p>
      </div>

      <div className="detail-grid compact-grid">
        <article className="detail-card">
          <span>Catalog Source</span>
          <strong>{pattern.source || "observed"}</strong>
          <p>{pattern.hit_count} hits</p>
        </article>
        <article className="detail-card">
          <span>Confidence</span>
          <strong>{Math.round((pattern.confidence || 0) * 100)}%</strong>
          <p>{pattern.template_hash}</p>
        </article>
        <article className="detail-card">
          <span>Analyst Rule Update</span>
          <strong>{override.label || "none"}</strong>
          <p>{override.exact_pattern || override.notes || "No analyst override applied yet."}</p>
        </article>
      </div>

      <div className="filter-actions">
        <button type="button" className="secondary-action danger-action" disabled={busy} onClick={() => onCreateFpTask(pattern)}>
          Create Rule Repair Job
        </button>
        <button type="button" className="secondary-action" onClick={onOpenFeedback}>
          Open Analyst Feedback
        </button>
      </div>
    </div>
  );
}
