import { useMemo, useState } from "react";

const DEFAULT_THREAT_TYPES = [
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

const STATE_LABELS = {
  threat: "Threat",
  "non-threat": "Non-Threat",
  "under-analyst-feedback": "Under Review",
  "not-a-log": "Not A Log"
};

function severityClass(severity) {
  return `severity-chip severity-${(severity || "medium").toLowerCase()}`;
}

function baseDraft(record) {
  return {
    notes: "",
    threatType: record.threat_type || record.threat_types?.[0] || "Insecure Input Validation"
  };
}

function verdictLabel(value) {
  if (value === "fp") return "False Positive";
  if (value === "fn") return "False Negative";
  if (value === "tp") return "True Positive";
  return "Unreviewed";
}

function stateLabel(value) {
  return STATE_LABELS[value] || "Unknown";
}

function normalizedEntries(record) {
  return Object.entries(record.normalized_log || {})
    .filter(([, value]) => value !== undefined && value !== null && String(value).trim() !== "")
    .map(([key, value]) => [key, value]);
}

function feedbackMetadata(record) {
  return record.feedback_json?.metadata || {};
}

function memoryUpdateSummary(record) {
  const metadata = feedbackMetadata(record);
  const regexEntry = Array.isArray(metadata.regex_patterns) ? metadata.regex_patterns[0] : null;
  return {
    label: record.feedback_json?.label || "",
    exactPattern: record.feedback_json?.exact_pattern || "",
    targetField: regexEntry?.target_field || "",
    regex: regexEntry?.regex || "",
    attackKinds: Array.isArray(metadata.attack_kinds) ? metadata.attack_kinds : [],
    threatTypes: Array.isArray(metadata.threat_types) ? metadata.threat_types : [],
    boundary: metadata.memory_boundary || ""
  };
}

function evidenceSummary(record) {
  return {
    rule_hits: record.rule_hits || record.score_breakdown?.rule_hits || [],
    field_contributions: record.field_contributions || record.score_breakdown?.field_scores || {},
    gate_results: record.gate_results || record.score_breakdown?.gate_results || {},
    suppressor_results: record.suppressor_results || record.score_breakdown?.suppressor_results || {},
    neighbor_matches: record.neighbor_matches || record.nearest_reviewed_logs || [],
    score_breakdown: record.score_breakdown || {},
    regex_matches: record.regex_matches || [],
    nearest_reviewed_logs: record.nearest_reviewed_logs || [],
    baseline_deviations: record.baseline_deviations || {},
    review_status: record.review_status || {}
  };
}

function InspectorPane({ mode, record }) {
  const memory = memoryUpdateSummary(record);
  if (mode === "raw") {
    return <pre>{record.raw_log || record.raw_payload || "No raw log available."}</pre>;
  }
  if (mode === "evidence") {
    const payload = evidenceSummary(record);
    return <pre>{JSON.stringify(payload, null, 2)}</pre>;
  }
  if (mode === "memory") {
    const payload = {
      verdict: record.feedback_json?.label || "none",
      exact_pattern: memory.exactPattern || null,
      memory_target_field: memory.targetField || null,
      regex_pattern: memory.regex || null,
      attack_kinds: memory.attackKinds,
      threat_types: memory.threatTypes,
      memory_boundary: memory.boundary || null,
      rule_hits: record.rule_hits || record.score_breakdown?.rule_hits || [],
      field_contributions: record.field_contributions || record.score_breakdown?.field_scores || {},
      gate_results: record.gate_results || record.score_breakdown?.gate_results || {},
      suppressor_results: record.suppressor_results || record.score_breakdown?.suppressor_results || {}
    };
    return <pre>{JSON.stringify(payload, null, 2)}</pre>;
  }
  if (mode === "feedback") {
    return <pre>{JSON.stringify(record.feedback_json || {}, null, 2)}</pre>;
  }
  const entries = normalizedEntries(record);
  if (!entries.length) {
    return <div className="empty-state compact">This line is currently treated as not-a-log or has no normalized fields.</div>;
  }
  return (
    <div className="kv-grid">
      {entries.map(([key, value]) => (
        <div key={key} className="kv-item">
          <span>{key}</span>
          <strong>{String(value)}</strong>
        </div>
      ))}
    </div>
  );
}

export default function InvestigationTable({
  pageData,
  threatTypes,
  busy,
  onLaunchReviewAgent,
  onPageChange
}) {
  const [expandedId, setExpandedId] = useState(null);
  const [drafts, setDrafts] = useState({});
  const [viewModes, setViewModes] = useState({});

  const totalPages = useMemo(() => {
    if (!pageData.page_size) return 1;
    return Math.max(1, Math.ceil((pageData.total || 0) / pageData.page_size));
  }, [pageData.page_size, pageData.total]);

  function toggleRow(id) {
    setExpandedId((current) => (current === id ? null : id));
  }

  function draftFor(record) {
    return drafts[record.id] || baseDraft(record);
  }

  function updateDraft(record, patch) {
    setDrafts((current) => ({
      ...current,
      [record.id]: {
        ...draftFor(record),
        ...patch
      }
    }));
  }

  function viewModeFor(record) {
    return viewModes[record.id] || "normalized";
  }

  function setViewMode(record, mode) {
    setViewModes((current) => ({
      ...current,
      [record.id]: mode
    }));
  }

  const availableThreatTypes = threatTypes?.length ? threatTypes : DEFAULT_THREAT_TYPES;

  if (!pageData.items?.length) {
    return <div className="empty-state">No logs match the current investigation filters.</div>;
  }

  return (
    <div className="record-shell">
      <div className="record-table">
        <div className="record-head">
          <span>Classification</span>
          <span>Endpoint</span>
          <span>Source</span>
          <span>File</span>
          <span>Observed</span>
        </div>
        <div className="record-body">
          {pageData.items.map((record) => {
            const draft = draftFor(record);
            const expanded = expandedId === record.id;
            const state = record.analysis_state || (record.is_threat ? "threat" : "non-threat");
            const memory = memoryUpdateSummary(record);
            const evidence = evidenceSummary(record);
            const regexCount = evidence.regex_matches?.length || 0;
            const nearestCount = evidence.nearest_reviewed_logs?.length || 0;
            const baselineFields = Object.keys(evidence.baseline_deviations?.fields || {});
            return (
              <div key={record.id} className={`record-row-shell ${expanded ? "is-open" : ""}`}>
                <button
                  type="button"
                  className={`record-row ${state === "threat" ? "is-threat" : "is-clean"}`}
                  onClick={() => toggleRow(record.id)}
                >
                  <div className="record-primary">
                    <span className={severityClass(record.severity || (state === "threat" ? "High" : state === "under-analyst-feedback" ? "Medium" : "Low"))}>
                      {state === "threat" ? record.severity || "Threat" : stateLabel(state)}
                    </span>
                    <strong>{record.threat_type || stateLabel(state)}</strong>
                    {record.threat_types?.length > 1 ? (
                      <div className="chip-wrap compact-chip-wrap">
                        {record.threat_types.slice(0, 4).map((item) => (
                          <span key={item} className="pattern-tag">
                            {item}
                          </span>
                        ))}
                      </div>
                    ) : null}
                    <p>{record.template_hash || "no-template"}</p>
                  </div>
                  <div className="record-cell">
                    <strong>{record.endpoint || "/"}</strong>
                    <p>
                      {record.method || "METHOD"} {record.status_code ?? "n/a"}
                    </p>
                  </div>
                  <div className="record-cell">
                    <strong>{record.source_ip || "unknown"}</strong>
                    <p>{record.service_name || "unknown"}</p>
                  </div>
                  <div className="record-cell">
                    <strong>{record.source_file || "live-stream"}</strong>
                    <p>line {record.line_number || "n/a"}</p>
                  </div>
                  <div className="record-cell">
                    <strong>{record.timestamp}</strong>
                    <p>{record.review_task_id ? `task #${record.review_task_id}` : verdictLabel(record.analyst_verdict)}</p>
                  </div>
                </button>

                {expanded ? (
                  <div className="record-detail">
                    <div className="record-detail-grid">
                      <article className="detail-card">
                        <span>Explanation</span>
                        <strong>{record.explanation || "No detection explanation for this event yet."}</strong>
                      </article>
                      <article className="detail-card">
                        <span>Recommended Action</span>
                        <strong>{record.recommended_action || "Analyst review required."}</strong>
                      </article>
                      <article className="detail-card">
                        <span>Analysis State</span>
                        <strong>{stateLabel(state)}</strong>
                        <p>{record.analysis_summary || verdictLabel(record.analyst_verdict)}</p>
                      </article>
                      <article className="detail-card">
                        <span>Rule Evidence</span>
                        <strong>{evidence.rule_hits?.length ? `${evidence.rule_hits.length} rule hits` : regexCount ? `${regexCount} regex matches` : `${nearestCount} nearby reviewed logs`}</strong>
                        <p>
                          {Object.keys(evidence.field_contributions || {}).length
                            ? `Field contributions tracked for ${Object.keys(evidence.field_contributions).slice(0, 3).join(", ")}.`
                            : baselineFields.length
                              ? `Baseline deviations observed in ${baselineFields.slice(0, 3).join(", ")}.`
                              : evidence.review_status?.round_required
                                ? "This boundary still needs analyst review."
                                : "No strong baseline deviation was recorded for this log."}
                        </p>
                      </article>
                    </div>

                    <div className="chip-wrap">
                      {(record.evidence || []).map((item) => (
                        <span key={item} className="evidence-chip">
                          {item}
                        </span>
                      ))}
                      {(memory.attackKinds || []).map((item) => (
                        <span key={`attack-${item}`} className="pattern-tag">
                          {item}
                        </span>
                      ))}
                    </div>

                    <div className="record-meta">
                      <div className="record-meta-block wide-block">
                        <span>Log Inspector</span>
                        <div className="tab-strip">
                          <button
                            type="button"
                            className={`secondary-action tab-action ${viewModeFor(record) === "normalized" ? "is-active" : ""}`}
                            onClick={() => setViewMode(record, "normalized")}
                          >
                            Normalized Fields
                          </button>
                          <button
                            type="button"
                            className={`secondary-action tab-action ${viewModeFor(record) === "evidence" ? "is-active" : ""}`}
                            onClick={() => setViewMode(record, "evidence")}
                          >
                            Rule Evidence
                          </button>
                          <button
                            type="button"
                            className={`secondary-action tab-action ${viewModeFor(record) === "memory" ? "is-active" : ""}`}
                            onClick={() => setViewMode(record, "memory")}
                          >
                            Rule Impact
                          </button>
                          <button
                            type="button"
                            className={`secondary-action tab-action ${viewModeFor(record) === "feedback" ? "is-active" : ""}`}
                            onClick={() => setViewMode(record, "feedback")}
                          >
                            Feedback JSON
                          </button>
                          <button
                            type="button"
                            className={`secondary-action tab-action ${viewModeFor(record) === "raw" ? "is-active" : ""}`}
                            onClick={() => setViewMode(record, "raw")}
                          >
                            Raw Log
                          </button>
                        </div>
                        <InspectorPane mode={viewModeFor(record)} record={record} />
                      </div>
                    </div>

                    <div className="record-feedback">
                      <div className="filter-grid analyst-fields">
                        {!record.is_threat ? (
                          <>
                            <div className="filter-field">
                              <label htmlFor={`threat-type-${record.id}`}>Threat Type</label>
                              <select
                                id={`threat-type-${record.id}`}
                                value={draft.threatType}
                                onChange={(event) => updateDraft(record, { threatType: event.target.value })}
                              >
                                {availableThreatTypes.map((item) => (
                                  <option key={item} value={item}>
                                    {item}
                                  </option>
                                ))}
                              </select>
                            </div>
                          </>
                        ) : null}
                        <div className="filter-field textarea-field analyst-notes">
                          <label htmlFor={`notes-${record.id}`}>Analyst Notes</label>
                          <textarea
                            id={`notes-${record.id}`}
                            value={draft.notes}
                            onChange={(event) => updateDraft(record, { notes: event.target.value })}
                            placeholder={record.is_threat ? "Why this is a false positive" : "Why this is a false negative"}
                          />
                        </div>
                      </div>
                      <div className="filter-actions">
                        {state === "threat" ? (
                          <button
                            type="button"
                            className="secondary-action danger-action"
                            disabled={busy}
                            onClick={() => onLaunchReviewAgent(record, draft, "fp")}
                          >
                            Open FP Catalog Repair
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="primary-action"
                            disabled={busy}
                            onClick={() => onLaunchReviewAgent(record, draft, "fn")}
                          >
                            {state === "under-analyst-feedback" ? "Open Review Repair" : "Open FN Catalog Repair"}
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      </div>

      <div className="pagination-bar">
        <span>
          Page {pageData.page} of {totalPages} ({pageData.total} logs)
        </span>
        <div className="filter-actions compact-actions">
          <button
            type="button"
            className="secondary-action"
            disabled={pageData.page <= 1}
            onClick={() => onPageChange(pageData.page - 1)}
          >
            Previous
          </button>
          <button
            type="button"
            className="secondary-action"
            disabled={pageData.page >= totalPages}
            onClick={() => onPageChange(pageData.page + 1)}
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}
