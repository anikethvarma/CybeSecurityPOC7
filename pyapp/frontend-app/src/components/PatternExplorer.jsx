export default function PatternExplorer({
  patterns,
  selectedPatternHash,
  onSelectPattern,
  onOpenFeedback,
  busy
}) {
  if (!patterns.length) {
    return <div className="empty-state">No threat rules are available yet.</div>;
  }

  return (
    <div className="pattern-table">
      <div className="pattern-head">
        <span>Threat Type</span>
        <span>Target Fields</span>
        <span>Rules</span>
        <span>Validation</span>
      </div>
      <div className="pattern-body">
        {patterns.map((pattern) => {
          const expanded = selectedPatternHash === pattern.threat_type;
          const rules = pattern.rules || [];
          const firstRule = rules[0] || {};
          const matchCount = rules.reduce((sum, rule) => sum + (rule.validation_stats?.match_count || 0), 0);
          const falseMatchCount = rules.reduce((sum, rule) => sum + (rule.validation_stats?.false_match_count || 0), 0);
          const targetFields = [...new Set(rules.map((rule) => rule.target_field).filter(Boolean))];
          return (
            <div key={pattern.threat_type} className={`pattern-row-shell ${expanded ? "is-open" : ""}`}>
              <button
                type="button"
                className={`pattern-row ${expanded ? "is-selected" : ""}`}
                onClick={() => onSelectPattern?.(pattern)}
              >
                <div className="pattern-primary">
                  <strong>{pattern.threat_type || "Unclassified threat"}</strong>
                  <p className="pattern-template">{firstRule.attack_kind || firstRule.regex || "No regex rules stored yet."}</p>
                  <p className="pattern-override-note">
                    {rules.length} rule{rules.length === 1 ? "" : "s"} | {matchCount} validated matches | {falseMatchCount} false matches
                  </p>
                  <div className="pattern-tags">
                    {[pattern.threat_type, pattern.attack_kind].filter(Boolean).slice(0, 3).map((tag) => (
                      <span key={tag} className="pattern-tag">
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="pattern-cell">
                  <strong>{targetFields.join(", ") || "n/a"}</strong>
                  <p>{rules.map((rule) => rule.target_field).filter(Boolean).slice(0, 2).join(", ") || "No target field"}</p>
                </div>
                <div className="pattern-cell">
                  <strong>{rules.length}</strong>
                  <p>{firstRule.enabled ? "enabled" : "disabled"}</p>
                </div>
                <div className="pattern-cell">
                  <strong>{matchCount ? `${Math.round((matchCount / Math.max(matchCount + falseMatchCount, 1)) * 100)}%` : "0%"}</strong>
                  <div className="confidence-bar compact">
                    <div
                      className="confidence-fill"
                      style={{ width: `${Math.max(8, matchCount ? Math.round((matchCount / Math.max(matchCount + falseMatchCount, 1)) * 100) : 8)}%` }}
                    />
                  </div>
                </div>
              </button>

              {expanded ? (
                <div className="pattern-detail">
                  <div className="detail-grid compact-grid">
                    <article className="detail-card">
                      <span>Attack Kind</span>
                      <strong>{pattern.attack_kind || firstRule.attack_kind || "n/a"}</strong>
                      <p>{pattern.threat_type}</p>
                    </article>
                    <article className="detail-card">
                      <span>Primary Regex</span>
                      <strong>{firstRule.regex || "No regex stored"}</strong>
                      <p>Target field: {firstRule.target_field || "n/a"}</p>
                    </article>
                    <article className="detail-card">
                      <span>Gate Count</span>
                      <strong>{rules.reduce((sum, rule) => sum + ((rule.required_conditions || []).length), 0)}</strong>
                      <p>Suppressors: {rules.reduce((sum, rule) => sum + ((rule.suppressor_conditions || []).length), 0)}</p>
                    </article>
                    <article className="detail-card">
                      <span>Status Policy</span>
                      <strong>{JSON.stringify(firstRule.status_code_policy || {})}</strong>
                      <p>Enabled rules update deterministically before vector similarity.</p>
                    </article>
                  </div>
                  <pre className="json-preview compact-json-preview">{JSON.stringify(pattern, null, 2)}</pre>
                  <div className="filter-actions">
                    <button type="button" className="secondary-action" onClick={() => onOpenFeedback?.()}>
                      Open Analyst Feedback
                    </button>
                  </div>
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}
