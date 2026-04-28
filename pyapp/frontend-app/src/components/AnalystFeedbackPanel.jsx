const THREAT_TYPES = [
  "Cross-Site Scripting (XSS)",
  "Sensitive Information Disclosure",
  "Broken Authentication",
  "Server-Side Template Injection (SSTI)",
  "Path Traversal",
  "OS Command Injection",
  "CSRF",
  "Rate Limiting Bypass",
  "IDOR",
  "Clickjacking",
  "Insecure Input Validation",
  "Open Redirect",
  "Cache Deception",
  "Cache Poisoning",
  "Local File Inclusion (LFI)",
  "Server Side Request Forgery (SSRF)",
  "Hardcoded Credential Exposure",
  "Remote Code Execution (RCE)",
  "Authentication Failures",
  "Recon / Scanner Indicators",
  "SQL Injection",
  "Blind SQL Injection"
];

const SEVERITIES = ["Low", "Medium", "High", "Critical"];

function formatLabel(label) {
  if (!label) {
    return "Unknown";
  }
  if (label === "tp") {
    return "True Positive";
  }
  if (label === "fp") {
    return "False Positive";
  }
  if (label === "fn") {
    return "False Negative";
  }
  return String(label).toUpperCase();
}

function formatWhen(value) {
  return value ? String(value) : "recently";
}

export default function AnalystFeedbackPanel({
  threat,
  reviewEvent,
  feedbackHistory,
  feedbackState,
  threatTypes = THREAT_TYPES,
  onChange,
  onDetectionFeedback,
  onFalseNegative
}) {
  const canReviewEvent = reviewEvent && !reviewEvent.is_threat;
  const availableThreatTypes = threatTypes?.length ? threatTypes : THREAT_TYPES;

  return (
    <div className="analyst-grid">
      <article className="detail-section analyst-card">
        <div className="panel-header">
          <h3>Rule Repair Review</h3>
          <span>{threat ? `Detection #${threat.id}` : "Select a threat"}</span>
        </div>

        {threat ? (
          <>
            <div className="review-summary">
              <strong>{threat.threat_type}</strong>
              <p>
                {threat.source_ip || "unknown"} on {threat.endpoint} from {threat.source_file || "live-stream"}
              </p>
            </div>

            <div className="feedback-form">
              <div className="filter-grid analyst-fields">
                <div className="filter-field">
                  <label htmlFor="analyst-name">Analyst</label>
                  <input
                    id="analyst-name"
                    type="text"
                    value={feedbackState.analyst}
                    onChange={(event) => onChange({ analyst: event.target.value })}
                    placeholder="SOC analyst"
                  />
                </div>
                <div className="filter-field textarea-field analyst-notes">
                  <label htmlFor="detection-notes">Review Notes</label>
                  <textarea
                    id="detection-notes"
                    value={feedbackState.detectionNotes}
                    onChange={(event) => onChange({ detectionNotes: event.target.value })}
                    placeholder="Reason for confirming or suppressing this detection"
                  />
                </div>
              </div>
              <div className="filter-actions">
                <button
                  type="button"
                  className="primary-action"
                  disabled={feedbackState.busy}
                  onClick={() => onDetectionFeedback("tp")}
                >
                  Confirm True Positive
                </button>
                <button
                  type="button"
                  className="secondary-action danger-action"
                  disabled={feedbackState.busy}
                  onClick={() => onDetectionFeedback("fp")}
                >
                  Mark False Positive
                </button>
              </div>
            </div>

            <div className="feedback-history">
              <div className="panel-header compact-header">
                <h3>Feedback History</h3>
                <span>{feedbackHistory.length} decisions</span>
              </div>
              {feedbackHistory.length ? (
                <div className="feedback-list">
                  {feedbackHistory.map((item) => (
                    <div key={item.id} className="feedback-row">
                      <strong>{formatLabel(item.label)}</strong>
                      <p>
                        {item.analyst || "analyst"} at {formatWhen(item.created_at)}
                      </p>
                      <span>{item.notes || "No notes provided."}</span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="empty-state compact">No analyst decisions recorded for this detection yet.</div>
              )}
            </div>
          </>
        ) : (
          <div className="empty-state compact">Select a rule finding to confirm it or mark it as a false positive.</div>
        )}
      </article>

      <article className="detail-section analyst-card">
        <div className="panel-header">
          <h3>False Negative Repair</h3>
          <span>{canReviewEvent ? `Event #${reviewEvent.id}` : "Select a clean timeline event"}</span>
        </div>

        {canReviewEvent ? (
          <>
            <div className="review-summary">
              <strong>{reviewEvent.endpoint}</strong>
              <p>
                {reviewEvent.source_ip || "unknown"} at {reviewEvent.timestamp} from{" "}
                {reviewEvent.source_file || "live-stream"}
              </p>
            </div>

            <div className="feedback-form">
              <div className="filter-grid analyst-fields">
                <div className="filter-field">
                  <label htmlFor="fn-analyst-name">Analyst</label>
                  <input
                    id="fn-analyst-name"
                    type="text"
                    value={feedbackState.analyst}
                    onChange={(event) => onChange({ analyst: event.target.value })}
                    placeholder="SOC analyst"
                  />
                </div>
                <div className="filter-field">
                  <label htmlFor="fn-threat-type">Threat Type</label>
                  <select
                    id="fn-threat-type"
                    value={feedbackState.fnThreatType}
                    onChange={(event) => onChange({ fnThreatType: event.target.value })}
                  >
                    {availableThreatTypes.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="filter-field">
                  <label htmlFor="fn-severity">Severity</label>
                  <select
                    id="fn-severity"
                    value={feedbackState.fnSeverity}
                    onChange={(event) => onChange({ fnSeverity: event.target.value })}
                  >
                    {SEVERITIES.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="filter-field textarea-field analyst-notes">
                  <label htmlFor="fn-notes">Missed Threat Notes</label>
                  <textarea
                    id="fn-notes"
                    value={feedbackState.fnNotes}
                    onChange={(event) => onChange({ fnNotes: event.target.value })}
                    placeholder="Why this event should have been detected"
                  />
                </div>
              </div>
              <div className="filter-actions">
                <button
                  type="button"
                  className="primary-action"
                  disabled={feedbackState.busy}
                  onClick={onFalseNegative}
                >
                  Record False Negative
                </button>
              </div>
            </div>
          </>
        ) : (
          <div className="empty-state compact">
            Click a clean event in the timeline to promote it into a threat and strengthen memory.
          </div>
        )}

        {feedbackState.notice ? <div className="feedback-note">{feedbackState.notice}</div> : null}
      </article>
    </div>
  );
}
