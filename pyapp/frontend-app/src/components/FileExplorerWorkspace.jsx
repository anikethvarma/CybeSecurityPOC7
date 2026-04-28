import FileRunExplorer from "./FileRunExplorer";

import { useEffect, useMemo, useState } from "react";

function formatJson(value) {
  if (!value) {
    return "Select a file to preview the complete JSON report.";
  }
  return JSON.stringify(value, null, 2);
}

function buildFullPreview(report) {
  if (!report) {
    return null;
  }
  const slimRecords = (report.records || []).map((record) => ({
    id: record?.id,
    run_id: record?.run_id,
    source_file: record?.source_file,
    line_number: record?.line_number,
    timestamp: record?.timestamp,
    analysis_state: record?.analysis_state,
    threat_type: record?.threat_type,
    threat_types: record?.threat_types || [],
    severity: record?.severity,
    confidence: record?.confidence,
    source_ip: record?.source_ip,
    endpoint: record?.endpoint,
    method: record?.method,
    status_code: record?.status_code,
    template_hash: record?.template_hash,
    rule_hits: record?.rule_hits || [],
    field_contributions: record?.field_contributions || {},
    gate_results: record?.gate_results || {},
    suppressor_results: record?.suppressor_results || {},
    neighbor_matches: record?.neighbor_matches || [],
    review_status: record?.review_status || {},
    feedback_json: record?.feedback_json || {}
  }));
  return {
    ...report,
    normalized_logs: report.normalized_logs || (report.records || []).map((record) => record.normalized_log || {}),
    records: slimRecords
  };
}

function jsonSections(report) {
  if (!report) {
    return {
      full: null,
      normalized_logs: null,
      threats: null,
      analyst_feedback: null
    };
  }
  return {
    full: buildFullPreview(report),
    normalized_logs: report.normalized_logs || (report.records || []).map((record) => record.normalized_log || {}),
    threats: report.threats || [],
    analyst_feedback: report.analyst_feedback || []
  };
}

export default function FileExplorerWorkspace({
  runs,
  selectedRunId,
  report,
  uploadState,
  isUploading,
  onSelectRun,
  onClear,
  onUpload,
  onDownload,
  onOpenInvestigation
}) {
  const [jsonSection, setJsonSection] = useState("full");
  const sections = useMemo(() => jsonSections(report), [report]);
  const activePayload = sections[jsonSection] ?? sections.full;

  useEffect(() => {
    setJsonSection(report ? "normalized_logs" : "full");
  }, [report?.run_id]);

  return (
    <div className="file-workspace">
      <section className="panel file-upload-panel">
        <div className="panel-header">
          <h2>File Intake</h2>
          <span>Upload a log file and generate a full JSON report</span>
        </div>
        <label className="upload-dropzone">
          <input
            type="file"
            accept=".csv,.json,.jsonl,.log,.txt"
            onClick={(event) => {
              event.currentTarget.value = "";
            }}
            onChange={(event) => onUpload(event.target.files?.[0])}
          />
          <strong>Choose Log File</strong>
          <p>Supported: csv, json, jsonl, log, txt</p>
        </label>
        <p className="muted-copy">{uploadState}</p>
      </section>

      <FileRunExplorer
        runs={runs}
        selectedRunId={selectedRunId}
        onSelectRun={onSelectRun}
        onClear={onClear}
      />

      <section className="panel file-report-panel">
        <div className="panel-header">
          <h2>File Report</h2>
          <span>{report ? `${report.source_file} | run #${report.run_id}` : "No run selected"}</span>
        </div>
        {isUploading ? (
          <div className="empty-state compact">
            The current upload is still being analyzed. It will appear here once the backend finishes and stores the completed run.
          </div>
        ) : report ? (
          <>
            <div className="overview-stats">
              <div className="overview-stat">
                <span>Processed Events</span>
                <strong>{report.processed_events}</strong>
              </div>
              <div className="overview-stat">
                <span>Threats</span>
                <strong>{report.total_threats}</strong>
              </div>
              <div className="overview-stat">
                <span>Non-Threats</span>
                <strong>{report.total_non_threats}</strong>
              </div>
              <div className="overview-stat">
                <span>Under Review</span>
                <strong>{report.total_under_review}</strong>
              </div>
              <div className="overview-stat">
                <span>Not A Log</span>
                <strong>{report.total_not_a_log}</strong>
              </div>
            </div>
            <div className="filter-actions">
              <button type="button" className="primary-action" onClick={() => onDownload(report.run_id)}>
                Download JSON
              </button>
              <button type="button" className="secondary-action" onClick={() => onOpenInvestigation(report)}>
                Open In Investigation
              </button>
            </div>
          </>
        ) : (
          <div className="empty-state compact">Pick a file run to view the full analyzed report.</div>
        )}
      </section>

      <section className="panel json-panel">
        <div className="panel-header">
          <h2>JSON Preview</h2>
          <span>{report ? `${jsonSection.replace("_", " ")} view` : "Normalized records, threats, and feedback"}</span>
        </div>
        {report ? (
          <>
            <div className="tab-strip">
              <button
                type="button"
                className={`secondary-action tab-action ${jsonSection === "full" ? "is-active" : ""}`}
                onClick={() => setJsonSection("full")}
              >
                Full Report
              </button>
              <button
                type="button"
                className={`secondary-action tab-action ${jsonSection === "normalized_logs" ? "is-active" : ""}`}
                onClick={() => setJsonSection("normalized_logs")}
              >
                Normalized Logs ({report.normalized_logs?.length || report.records?.length || 0})
              </button>
              <button
                type="button"
                className={`secondary-action tab-action ${jsonSection === "threats" ? "is-active" : ""}`}
                onClick={() => setJsonSection("threats")}
              >
                Threats ({report.threats?.length || 0})
              </button>
              <button
                type="button"
                className={`secondary-action tab-action ${jsonSection === "analyst_feedback" ? "is-active" : ""}`}
                onClick={() => setJsonSection("analyst_feedback")}
              >
                Feedback ({report.analyst_feedback?.length || 0})
              </button>
            </div>
            <pre className="json-preview">{formatJson(activePayload)}</pre>
          </>
        ) : (
          <pre className="json-preview">{formatJson(report)}</pre>
        )}
      </section>
    </div>
  );
}
