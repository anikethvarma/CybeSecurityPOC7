import { useEffect, useMemo, useState } from "react";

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

const HISTORY_STATUS_OPTIONS = ["active", "revised", "closed"];

function safeObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function safeArray(value) {
  return Array.isArray(value) ? value : [];
}

function labelize(value) {
  return String(value || "")
    .replaceAll("-", " ")
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

function verdictLabel(value) {
  if (value === "fp") return "False Positive";
  if (value === "fn") return "False Negative";
  if (value === "tp") return "True Positive";
  return labelize(value || "review");
}

function formatTime(value) {
  if (!value) return "n/a";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

function taskLabel(task) {
  return String(task?.payload?.label || task?.result?.feedback_label || "").toLowerCase();
}

function taskStatusText(task) {
  const status = String(task?.status || "open").toLowerCase();
  if (status === "running") return "Running";
  if (status === "completed") return "Completed";
  if (status === "open") return "Waiting For Review";
  return labelize(status);
}

function taskRegex(task) {
  return (
    task?.result?.proposed_regex ||
    task?.result?.pattern_regex ||
    task?.payload?.analysis?.proposed_regex ||
    task?.payload?.analysis?.pattern_regex ||
    task?.result?.exact_pattern ||
    ""
  );
}

function taskTargetField(task) {
  return (
    task?.result?.target_field ||
    task?.result?.memory_target_field ||
    task?.payload?.analysis?.target_field ||
    task?.payload?.analysis?.memory_target_field ||
    task?.payload?.current_rule?.target_field ||
    "URL"
  );
}

function taskThreatType(task, threatTypes) {
  return (
    task?.result?.threat_type ||
    task?.payload?.analysis?.threat_type ||
    task?.threat_type ||
    threatTypes?.[0] ||
    "Insecure Input Validation"
  );
}

function taskValidation(task) {
  return safeObject(task?.result?.validation_stats || task?.payload?.analysis?.validation_stats);
}

function taskProgress(task) {
  return safeArray(task?.progress?.length ? task.progress : task?.result?.progress);
}

function currentRule(task) {
  return safeObject(task?.payload?.current_rule || task?.result?.current_rule);
}

function feedbackMetadata(record) {
  return safeObject(record?.metadata);
}

function feedbackRules(record) {
  const metadata = feedbackMetadata(record);
  const regexEntry = safeArray(metadata.regex_patterns)[0] || null;
  return {
    oldRule: safeObject(metadata.old_rule),
    updatedRule: safeObject(metadata.updated_rule),
    validation: safeObject(metadata.validation_stats),
    regexEntry,
    blocked: Boolean(metadata.blocked_for_overlap_review)
  };
}

function baseTaskDraft(task, threatTypes) {
  return {
    notes: task?.notes || "",
    patternHint: task?.payload?.pattern_hint || "",
    threatType: taskThreatType(task, threatTypes),
    exactPattern: taskRegex(task)
  };
}

function baseFeedbackDraft(record) {
  return {
    notes: record?.notes || "",
    status: record?.status || "active"
  };
}

function SummaryCard({ label, value, note }) {
  return (
    <article className="detail-card">
      <span>{label}</span>
      <strong>{value || "n/a"}</strong>
      <p>{note || "No extra detail available."}</p>
    </article>
  );
}

function ProgressPanel({ steps }) {
  if (!steps.length) return null;
  return (
    <div className="progress-timeline">
      {steps.map((step) => (
        <article key={`${step.key}-${step.title}`} className={`progress-step status-${step.status || "pending"}`}>
          <div className="progress-marker" />
          <div>
            <strong>{step.title}</strong>
            <p>{step.detail || "No detail provided."}</p>
          </div>
        </article>
      ))}
    </div>
  );
}

function RegexCard({ label, regex, targetField, note }) {
  return (
    <article className="pattern-detail analyst-regex-card">
      <span>{label}</span>
      <code className="analyst-regex-block">{regex || "No regex available."}</code>
      <p>{targetField ? `Target field: ${targetField}` : note || "No target field stored."}</p>
    </article>
  );
}

function QueuePanel({ title, subtitle, items, selectedId, emptyLabel, onSelect, renderTitle, renderMeta }) {
  return (
    <div className="analyst-queue-panel">
      <div className="review-summary compact-summary">
        <strong>{title}</strong>
        <p>{subtitle}</p>
      </div>
      {items.length ? (
        <div className="analyst-list">
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`analyst-list-row ${selectedId === item.id ? "is-selected" : ""}`}
              onClick={() => onSelect(item.id)}
            >
              <div className="analyst-list-copy">
                <strong>{renderTitle(item)}</strong>
                <p>{renderMeta(item)}</p>
              </div>
              <span className="mono-pill task-status">{item.status ? taskStatusText(item) : labelize(item.status || "record")}</span>
            </button>
          ))}
        </div>
      ) : (
        <div className="empty-state compact">{emptyLabel}</div>
      )}
    </div>
  );
}

function TaskDetail({ task, draft, setDraft, threatTypes, busy, onIterateTask, onResolveTask }) {
  if (!task) {
    return <div className="empty-state">No repair task selected. Open a catalog repair from the investigation queue to review its regex change.</div>;
  }

  const label = taskLabel(task) || "review";
  const blocked = Boolean(task?.result?.blocked_for_overlap_review || task?.payload?.analysis?.blocked_for_overlap_review);
  const previousRule = currentRule(task);
  const proposedRegex = draft.exactPattern || taskRegex(task);
  const targetField = taskTargetField(task);
  const threatType = draft.threatType || taskThreatType(task, threatTypes);
  const validation = taskValidation(task);
  const validationEntries = Object.entries(validation).filter(([, value]) => value !== undefined && value !== null && value !== "");

  return (
    <div className="task-review-stack">
      <div className="detail-grid compact-grid">
        <SummaryCard
          label="Repair Mode"
          value={verdictLabel(label)}
          note={blocked ? "Catalog update is paused until the overlap condition is reviewed." : "The agent-derived regex is ready for approval or another refinement pass."}
        />
        <SummaryCard
          label="Threat Family"
          value={threatType}
          note={task?.result?.attack_kind || task?.payload?.analysis?.attack_kind || "Threat family selection is part of the repair flow."}
        />
        <SummaryCard
          label="Severity"
          value={task?.result?.severity || task?.payload?.analysis?.severity || "Pending"}
          note="Severity is now agent-derived during the repair process."
        />
        <SummaryCard
          label="Repair State"
          value={taskStatusText(task)}
          note={`Created ${formatTime(task.created_at)} | Updated ${formatTime(task.updated_at)}`}
        />
      </div>

      <ProgressPanel steps={taskProgress(task)} />

      <section className="analyst-section">
        <div className="panel-header">
          <h2>Regex Review</h2>
          <span>{blocked ? "Old and new regex are currently under overlap review." : "Compare the stored rule with the agent proposal."}</span>
        </div>
        <div className="analyst-regex-grid">
          <RegexCard
            label="Previous Regex"
            regex={previousRule.regex || ""}
            targetField={previousRule.target_field || previousRule.targetField || ""}
            note="No previous catalog regex was stored for this task."
          />
          <RegexCard
            label="Proposed Regex"
            regex={proposedRegex}
            targetField={targetField}
            note="The agent has not produced a new regex yet."
          />
        </div>
        {validationEntries.length ? (
          <div className="kv-grid compact-kv-grid">
            {validationEntries.map(([key, value]) => (
              <div key={key} className="kv-item">
                <span>{labelize(key)}</span>
                <strong>{String(value)}</strong>
              </div>
            ))}
          </div>
        ) : null}
      </section>

      <section className="analyst-section">
        <div className="panel-header">
          <h2>Repair Controls</h2>
          <span>No log-by-log analyst selections are required in this view.</span>
        </div>
        <div className="filter-grid analyst-repair-grid">
          <div className="filter-field">
            <label htmlFor="repair-threat-type">Threat Type</label>
            <select
              id="repair-threat-type"
              value={draft.threatType}
              onChange={(event) => setDraft((current) => ({ ...current, threatType: event.target.value }))}
            >
              {(threatTypes?.length ? threatTypes : DEFAULT_THREAT_TYPES).map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </div>
          <div className="filter-field">
            <label htmlFor="repair-exact-pattern">Proposed Regex</label>
            <input
              id="repair-exact-pattern"
              type="text"
              value={draft.exactPattern}
              onChange={(event) => setDraft((current) => ({ ...current, exactPattern: event.target.value }))}
              placeholder="Agent proposal or analyst-edited regex"
            />
          </div>
          <div className="filter-field textarea-field">
            <label htmlFor="repair-pattern-hint">Pattern Hint</label>
            <textarea
              id="repair-pattern-hint"
              value={draft.patternHint}
              onChange={(event) => setDraft((current) => ({ ...current, patternHint: event.target.value }))}
              placeholder="Optional hint for the next regex refinement round."
            />
          </div>
          <div className="filter-field textarea-field">
            <label htmlFor="repair-notes">Repair Notes</label>
            <textarea
              id="repair-notes"
              value={draft.notes}
              onChange={(event) => setDraft((current) => ({ ...current, notes: event.target.value }))}
              placeholder="Document why the previous regex failed and what this update should improve."
            />
          </div>
        </div>
        <div className="filter-actions">
          <button type="button" className="secondary-action" disabled={busy} onClick={() => onIterateTask(task, draft)}>
            Ask Agent To Refine Again
          </button>
          <button type="button" className="primary-action" disabled={busy} onClick={() => onResolveTask(task, draft)}>
            {blocked ? "Approve Regex Update" : "Apply Regex Update"}
          </button>
        </div>
      </section>
    </div>
  );
}

function HistoryDetail({ record, draft, setDraft, busy, onUpdateFeedback }) {
  if (!record) {
    return <div className="empty-state">No repair history selected yet.</div>;
  }

  const { oldRule, updatedRule, validation, regexEntry, blocked } = feedbackRules(record);
  const validationEntries = Object.entries(validation).filter(([, value]) => value !== undefined && value !== null && value !== "");

  return (
    <div className="task-review-stack">
      <div className="detail-grid compact-grid">
        <SummaryCard
          label="Feedback Verdict"
          value={verdictLabel(record.label)}
          note={`Threat type: ${record.threat_type || "n/a"} | Status: ${labelize(record.status)}`}
        />
        <SummaryCard
          label="Severity"
          value={record.severity || "n/a"}
          note={`Created ${formatTime(record.created_at)} | Updated ${formatTime(record.updated_at)}`}
        />
        <SummaryCard
          label="Catalog Outcome"
          value={blocked ? "Blocked For Review" : "Catalog Updated"}
          note={record.exact_pattern || regexEntry?.regex || "No final regex stored on this record."}
        />
        <SummaryCard
          label="Target Field"
          value={regexEntry?.target_field || updatedRule.target_field || oldRule.target_field || "n/a"}
          note="History view focuses on previous and updated regex values only."
        />
      </div>

      <section className="analyst-section">
        <div className="panel-header">
          <h2>Regex Change History</h2>
          <span>{blocked ? "This repair was paused during overlap review." : "Stored catalog change."}</span>
        </div>
        <div className="analyst-regex-grid">
          <RegexCard
            label="Previous Regex"
            regex={oldRule.regex || ""}
            targetField={oldRule.target_field || ""}
            note="No previous regex stored."
          />
          <RegexCard
            label="Updated Regex"
            regex={updatedRule.regex || regexEntry?.regex || record.exact_pattern || ""}
            targetField={updatedRule.target_field || regexEntry?.target_field || ""}
            note="No updated regex stored."
          />
        </div>
        {validationEntries.length ? (
          <div className="kv-grid compact-kv-grid">
            {validationEntries.map(([key, value]) => (
              <div key={key} className="kv-item">
                <span>{labelize(key)}</span>
                <strong>{String(value)}</strong>
              </div>
            ))}
          </div>
        ) : null}
      </section>

      <section className="analyst-section">
        <div className="panel-header">
          <h2>Record Notes</h2>
          <span>History remains editable for notes and lifecycle only.</span>
        </div>
        <div className="filter-grid analyst-history-grid">
          <div className="filter-field">
            <label htmlFor="feedback-history-status">Status</label>
            <select
              id="feedback-history-status"
              value={draft.status}
              onChange={(event) => setDraft((current) => ({ ...current, status: event.target.value }))}
            >
              {HISTORY_STATUS_OPTIONS.map((item) => (
                <option key={item} value={item}>
                  {labelize(item)}
                </option>
              ))}
            </select>
          </div>
          <div className="filter-field textarea-field analyst-history-notes">
            <label htmlFor="feedback-history-notes">Notes</label>
            <textarea
              id="feedback-history-notes"
              value={draft.notes}
              onChange={(event) => setDraft((current) => ({ ...current, notes: event.target.value }))}
            />
          </div>
        </div>
        <div className="filter-actions">
          <button
            type="button"
            className="primary-action"
            disabled={busy}
            onClick={() =>
              onUpdateFeedback(record, {
                notes: draft.notes,
                status: draft.status
              })
            }
          >
            Save History Notes
          </button>
        </div>
      </section>
    </div>
  );
}

export default function AnalystFeedbackWorkspace({
  tasks,
  feedbackRecords,
  threatTypes,
  selectedTaskId,
  selectedFeedbackId,
  onSelectTask,
  onSelectFeedback,
  onIterateTask,
  onResolveTask,
  onUpdateFeedback,
  busy
}) {
  const availableThreatTypes = threatTypes?.length ? threatTypes : DEFAULT_THREAT_TYPES;
  const [activePane, setActivePane] = useState("tasks");

  const taskItems = useMemo(() => {
    const rank = { open: 0, running: 1, completed: 2 };
    return [...safeArray(tasks)].sort((left, right) => {
      const leftRank = rank[String(left?.status || "open").toLowerCase()] ?? 9;
      const rightRank = rank[String(right?.status || "open").toLowerCase()] ?? 9;
      if (leftRank !== rightRank) return leftRank - rightRank;
      return new Date(right?.updated_at || right?.created_at || 0).getTime() - new Date(left?.updated_at || left?.created_at || 0).getTime();
    });
  }, [tasks]);

  const historyItems = useMemo(
    () =>
      [...safeArray(feedbackRecords)].sort(
        (left, right) =>
          new Date(right?.updated_at || right?.created_at || 0).getTime() -
          new Date(left?.updated_at || left?.created_at || 0).getTime()
      ),
    [feedbackRecords]
  );

  const selectedTask = useMemo(
    () => taskItems.find((item) => item.id === selectedTaskId) || taskItems[0] || null,
    [taskItems, selectedTaskId]
  );
  const selectedFeedback = useMemo(
    () => historyItems.find((item) => item.id === selectedFeedbackId) || historyItems[0] || null,
    [historyItems, selectedFeedbackId]
  );

  const [taskDraft, setTaskDraft] = useState(baseTaskDraft(selectedTask, availableThreatTypes));
  const [feedbackDraft, setFeedbackDraft] = useState(baseFeedbackDraft(selectedFeedback));

  useEffect(() => {
    setTaskDraft(baseTaskDraft(selectedTask, availableThreatTypes));
  }, [selectedTask?.id, selectedTask?.updated_at, availableThreatTypes]);

  useEffect(() => {
    setFeedbackDraft(baseFeedbackDraft(selectedFeedback));
  }, [selectedFeedback?.id, selectedFeedback?.updated_at]);

  useEffect(() => {
    if (selectedTaskId && taskItems.some((item) => item.id === selectedTaskId)) {
      setActivePane("tasks");
    }
  }, [selectedTaskId, taskItems]);

  useEffect(() => {
    if (selectedFeedbackId && historyItems.some((item) => item.id === selectedFeedbackId)) {
      setActivePane("history");
    }
  }, [selectedFeedbackId, historyItems]);

  return (
    <div className="analyst-workspace analyst-feedback-layout">
      <section className="panel analyst-side-panel">
        <div className="panel-header">
          <h2>Regex Repair Queue</h2>
          <span>{activePane === "tasks" ? `${taskItems.length} tasks` : `${historyItems.length} records`}</span>
        </div>

        <div className="analyst-tabs">
          <button
            type="button"
            className={`rail-link ${activePane === "tasks" ? "is-active" : ""}`}
            onClick={() => setActivePane("tasks")}
          >
            Open Repairs
          </button>
          <button
            type="button"
            className={`rail-link ${activePane === "history" ? "is-active" : ""}`}
            onClick={() => setActivePane("history")}
          >
            Repair History
          </button>
        </div>

        {activePane === "tasks" ? (
          <QueuePanel
            title="Agent Repair Jobs"
            subtitle="Each task compares the previously stored regex with the latest agent proposal."
            items={taskItems}
            selectedId={selectedTask?.id}
            emptyLabel="No repair jobs are open right now."
            onSelect={(id) => {
              setActivePane("tasks");
              onSelectTask(id);
            }}
            renderTitle={(task) => `${verdictLabel(taskLabel(task))} | ${task.threat_type || task.result?.threat_type || "catalog repair"}`}
            renderMeta={(task) => `${taskStatusText(task)} | ${task.template_hash || "no-template"} | updated ${formatTime(task.updated_at)}`}
          />
        ) : (
          <QueuePanel
            title="Applied Repairs"
            subtitle="Use history to confirm what regex changed and keep repair notes up to date."
            items={historyItems}
            selectedId={selectedFeedback?.id}
            emptyLabel="No repair history is available yet."
            onSelect={(id) => {
              setActivePane("history");
              onSelectFeedback(id);
            }}
            renderTitle={(record) => `${verdictLabel(record.label)} | ${record.threat_type || "feedback record"}`}
            renderMeta={(record) => `${labelize(record.status)} | updated ${formatTime(record.updated_at)}`}
          />
        )}
      </section>

      <section className="panel analyst-detail-panel">
        {activePane === "tasks" ? (
          <TaskDetail
            task={selectedTask}
            draft={taskDraft}
            setDraft={setTaskDraft}
            threatTypes={availableThreatTypes}
            busy={busy}
            onIterateTask={onIterateTask}
            onResolveTask={onResolveTask}
          />
        ) : (
          <HistoryDetail
            record={selectedFeedback}
            draft={feedbackDraft}
            setDraft={setFeedbackDraft}
            busy={busy}
            onUpdateFeedback={onUpdateFeedback}
          />
        )}
      </section>
    </div>
  );
}
