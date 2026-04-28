import { startTransition, useEffect, useMemo, useState } from "react";
import AnalystFeedbackWorkspace from "./components/AnalystFeedbackWorkspace";
import FileExplorerWorkspace from "./components/FileExplorerWorkspace";
import InvestigationFilters from "./components/InvestigationFilters";
import InvestigationTable from "./components/InvestigationTable";
import MetricStrip from "./components/MetricStrip";
import PatternExplorer from "./components/PatternExplorer";
import SettingsWorkspace from "./components/SettingsWorkspace";

function localSafeHost(hostname) {
  return hostname === "localhost" ? "127.0.0.1" : hostname;
}

function defaultApiBase() {
  if (import.meta.env.DEV) {
    return "http://127.0.0.1:8081";
  }
  if (typeof window !== "undefined" && window.location?.origin) {
    const current = new URL(window.location.origin);
    current.hostname = localSafeHost(current.hostname);
    return current.origin;
  }
  return "";
}

const API_BASE = import.meta.env.VITE_API_BASE_URL || defaultApiBase();
const REQUEST_TIMEOUT_MS = 30000;
const FALLBACK_POLL_MS = 15000;

const EMPTY_METRICS = {
  processed_events: 0,
  detections: 0,
  llm_calls: 0,
  llm_ratio: 0,
  tracked_patterns: 0,
  queued_events: 0,
  embeddings_generated: 0,
  template_cache_hits: 0,
  recent_incidents: 0
};

const EMPTY_PAGE = {
  page: 1,
  page_size: 25,
  total: 0,
  items: []
};

function apiUrl(path) {
  return `${API_BASE}${path}`;
}

function normalizeSourceFile(value) {
  return String(value || "")
    .split(/[\\/]/)
    .filter(Boolean)
    .pop() || "";
}

async function fetchWithTimeout(url, options = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
  if (!timeoutMs || timeoutMs <= 0) {
    try {
      return await fetch(url, options);
    } catch (error) {
      if (error?.name === "TypeError") {
        throw new Error("Failed to reach the backend service. Check that the FastAPI server is running.");
      }
      throw error;
    }
  }
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (error) {
    if (error?.name === "AbortError") {
      throw new Error("The request took too long and was cancelled. Please try again.");
    }
    if (error?.name === "TypeError") {
      throw new Error("Failed to reach the backend service. Check that the FastAPI server is running.");
    }
    throw error;
  } finally {
    window.clearTimeout(timer);
  }
}

async function fetchJson(url) {
  const response = await fetchWithTimeout(url);
  if (!response.ok) {
    throw new Error(`Request failed: ${response.status}`);
  }
  return response.json();
}

async function postJson(url, payload) {
  const response = await fetchWithTimeout(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data?.detail || `Request failed: ${response.status}`);
  }
  return data;
}

async function uploadFile(url, file) {
  const body = new FormData();
  body.append("file", file);
  const response = await fetchWithTimeout(url, { method: "POST", body }, 0);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data?.detail || `Upload failed: ${response.status}`);
  }
  return data;
}

function currentRoute() {
  if (window.location.pathname === "/files") {
    return "/files";
  }
  if (window.location.pathname === "/analyst-feedback") {
    return "/analyst-feedback";
  }
  if (window.location.pathname === "/settings") {
    return "/settings";
  }
  return "/";
}

export default function App() {
  const [route, setRoute] = useState(currentRoute);
  const [metrics, setMetrics] = useState(EMPTY_METRICS);
  const [patterns, setPatterns] = useState([]);
  const [pageData, setPageData] = useState(EMPTY_PAGE);
  const [fileRuns, setFileRuns] = useState([]);
  const [threatTypes, setThreatTypes] = useState([]);
  const [analystTasks, setAnalystTasks] = useState([]);
  const [feedbackRecords, setFeedbackRecords] = useState([]);
  const [selectedRunId, setSelectedRunId] = useState(null);
  const [fileReport, setFileReport] = useState(null);
  const [settingsState, setSettingsState] = useState(null);
  const [status, setStatus] = useState("Loading security operations console...");
  const [connection] = useState("Polling active");
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [busy, setBusy] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [pendingUploadRunId, setPendingUploadRunId] = useState(null);
  const [uploadState, setUploadState] = useState("Upload a file to generate a complete JSON report.");
  const [filters, setFilters] = useState({
    runId: "",
    threatState: "all",
    severity: "",
    threatType: "",
    search: "",
    pageSize: 25
  });
  const [page, setPage] = useState(1);
  const [selectedPatternHash, setSelectedPatternHash] = useState(null);
  const [selectedTaskId, setSelectedTaskId] = useState(null);
  const [selectedFeedbackId, setSelectedFeedbackId] = useState(null);
  const runOptions = useMemo(
    () =>
      fileRuns.map((run) => ({
        id: run.id,
        label: `${normalizeSourceFile(run.source_file)} | run #${run.id}`
      })),
    [fileRuns]
  );

  async function refreshCoreState({ includePatterns = false } = {}) {
    const requests = [
      ["metrics", fetchJson(apiUrl("/api/v1/metrics"))],
      ["runs", fetchJson(apiUrl("/api/v1/files?limit=100"))],
      ["threatTypes", fetchJson(apiUrl("/api/v1/threat-types"))]
    ];
    if (includePatterns) {
      requests.push(["patterns", fetchJson(apiUrl("/api/v1/threat-catalog?limit=80"))]);
    }
    const results = await Promise.allSettled(requests.map(([, request]) => request));
    results.forEach((result, index) => {
      const key = requests[index]?.[0];
      if (result.status !== "fulfilled") return;
      if (key === "metrics") setMetrics(result.value);
      if (key === "runs") setFileRuns(result.value);
      if (key === "threatTypes") setThreatTypes(Array.isArray(result.value) ? result.value : []);
      if (key === "patterns") setPatterns(result.value);
    });
  }

  const analytics = useMemo(
    () => ({
      total: metrics.processed_events,
      threatsCount: metrics.detections,
      clean: Math.max((metrics.processed_events || 0) - (metrics.detections || 0), 0),
      threatRate: metrics.processed_events > 0 ? (metrics.detections || 0) / metrics.processed_events : 0,
      llmRatio: `${Math.round((metrics.llm_ratio || 0) * 10000) / 100}%`,
      topThreats: [],
      topServices: [],
      liveHealth: "Polling"
    }),
    [metrics, connection]
  );

  useEffect(() => {
    const onPopState = () => setRoute(currentRoute());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function loadShared() {
      if (isUploading) {
        return;
      }
      const requests = [
        ["metrics", fetchJson(apiUrl("/api/v1/metrics"))],
        ["runs", fetchJson(apiUrl("/api/v1/files?limit=100"))],
        ["threatTypes", fetchJson(apiUrl("/api/v1/threat-types"))]
      ];
      if (route === "/") {
        requests.push(["patterns", fetchJson(apiUrl("/api/v1/threat-catalog?limit=80"))]);
      }
      if (route === "/analyst-feedback") {
        requests.push(["tasks", fetchJson(apiUrl("/api/v1/analyst-tasks?limit=50"))]);
        requests.push(["feedback", fetchJson(apiUrl("/api/v1/analyst-feedback?limit=100"))]);
      }

      const results = await Promise.allSettled(requests.map(([, request]) => request));
      if (cancelled) {
        return;
      }
      results.forEach((result, index) => {
        const key = requests[index]?.[0];
        if (result.status !== "fulfilled") {
          return;
        }
        if (key === "metrics") {
          setMetrics(result.value);
        }
        if (key === "runs") {
          setFileRuns(result.value);
        }
        if (key === "patterns") {
          setPatterns(result.value);
        }
        if (key === "threatTypes") {
          setThreatTypes(Array.isArray(result.value) ? result.value : []);
        }
        if (key === "tasks") {
          setAnalystTasks(result.value);
        }
        if (key === "feedback") {
          setFeedbackRecords(result.value);
        }
      });

      const failures = results.filter((item) => item.status === "rejected");
      if (failures.length) {
        const firstFailure = failures[0];
        const message =
          firstFailure.status === "rejected"
            ? firstFailure.reason?.message || "Some platform sections could not be refreshed."
            : "Some platform sections could not be refreshed.";
        setStatus(message);
      }
    }

    loadShared();
    return () => {
      cancelled = true;
    };
  }, [refreshNonce, route, isUploading]);

  useEffect(() => {
    if (route !== "/settings" || isUploading) {
      return;
    }
    let cancelled = false;

    async function loadSettings() {
      try {
        const data = await fetchJson(apiUrl("/api/v1/platform-settings"));
        if (!cancelled) {
          setSettingsState(data);
          setStatus("Platform settings synchronized.");
        }
      } catch (error) {
        if (!cancelled) {
          setStatus(error.message || "Unable to load platform settings.");
        }
      }
    }

    loadSettings();
    return () => {
      cancelled = true;
    };
  }, [route, refreshNonce, isUploading]);

  useEffect(() => {
    if (route !== "/" || isUploading) {
      return;
    }
    let cancelled = false;

    async function loadRecords() {
      const search = new URLSearchParams();
      search.set("page", String(page));
      search.set("page_size", String(filters.pageSize));
      search.set("threat_state", filters.threatState);
      if (filters.runId) {
        search.set("run_id", String(filters.runId));
      }
      if (filters.severity) {
        search.set("severity", filters.severity);
      }
      if (filters.threatType) {
        search.set("threat_type", filters.threatType);
      }
      if (filters.search) {
        search.set("search", filters.search);
      }
      try {
        const data = await fetchJson(apiUrl(`/api/v1/records?${search.toString()}`));
        if (!cancelled) {
          setPageData(data);
          setStatus(`Investigation queue synchronized with ${data.total} matching logs.`);
        }
      } catch (error) {
        if (!cancelled) {
          setStatus(error.message || "Unable to load investigation records.");
        }
      }
    }

    loadRecords();
    return () => {
      cancelled = true;
    };
  }, [route, filters, page, refreshNonce, isUploading]);

  useEffect(() => {
    if (route !== "/files" || !selectedRunId || isUploading) {
      return;
    }
    let cancelled = false;

    async function loadReport() {
      try {
        const data = await fetchJson(
          apiUrl(`/api/v1/files/report?run_id=${encodeURIComponent(String(selectedRunId))}`)
        );
        if (!cancelled) {
          setFileReport(data);
          setStatus(`Loaded full report for ${data.source_file}, run #${data.run_id}.`);
        }
      } catch (error) {
        if (!cancelled) {
          setStatus(error.message || "Unable to load file report.");
        }
      }
    }

    loadReport();
    return () => {
      cancelled = true;
    };
  }, [route, selectedRunId, refreshNonce, isUploading]);

  useEffect(() => {
    if (!isUploading || !pendingUploadRunId) {
      return;
    }
    let cancelled = false;

    async function monitorUploadRun() {
      try {
        const runs = await fetchJson(apiUrl("/api/v1/files?limit=100&include_processing=true"));
        if (cancelled) {
          return;
        }
        const run = runs.find((item) => Number(item.id) === Number(pendingUploadRunId));
        if (!run) {
          return;
        }
        if (run.status === "completed") {
          const report = await fetchJson(
            apiUrl(`/api/v1/files/report?run_id=${encodeURIComponent(String(run.id))}`)
          );
          if (cancelled) {
            return;
          }
          await refreshCoreState({ includePatterns: true });
          setSelectedRunId(run.id);
          setFileReport(report);
          setUploadState(`${normalizeSourceFile(run.source_file)} | run #${run.id}: ${run.processed_events || report.processed_events} logs, ${run.detections || report.detections} detections.`);
          setStatus(`File ${normalizeSourceFile(run.source_file)} finished analysis as run #${run.id}.`);
          setPendingUploadRunId(null);
          setIsUploading(false);
          setBusy(false);
          setRefreshNonce((value) => value + 1);
          return;
        }
        if (run.status === "failed") {
          if (cancelled) {
            return;
          }
          await refreshCoreState({ includePatterns: true });
          const message = run.notes || `Analysis failed for run #${run.id}.`;
          setUploadState(message);
          setStatus(message);
          setPendingUploadRunId(null);
          setIsUploading(false);
          setBusy(false);
          setRefreshNonce((value) => value + 1);
        }
      } catch (error) {
        if (!cancelled) {
          setStatus(error.message || "Unable to monitor the current upload.");
        }
      }
    }

    monitorUploadRun();
    const interval = window.setInterval(monitorUploadRun, 4000);
    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [isUploading, pendingUploadRunId]);

  useEffect(() => {
    if (isUploading) {
      return undefined;
    }
    const interval = window.setInterval(() => {
      startTransition(() => setRefreshNonce((value) => value + 1));
    }, FALLBACK_POLL_MS);
    return () => window.clearInterval(interval);
  }, [isUploading]);

  function navigate(path) {
    if (path !== window.location.pathname) {
      window.history.pushState({}, "", path);
    }
    setRoute(path);
  }

  function handleFilterChange(next) {
    setFilters(next);
    setPage(1);
  }

  async function handleLaunchReviewAgent(record, draft, label) {
    if (!record?.id) {
      return;
    }
    setBusy(true);
    try {
      const task = await postJson(apiUrl("/api/v1/agent/tasks/feedback-repair"), {
        event_id: record.id,
        detection_id: record.detection_id || undefined,
        label,
        notes: draft.notes || undefined,
        threat_type: draft.threatType || undefined
      });
      setSelectedTaskId(task.id);
      if (task?.result?.feedback_id) {
        setSelectedFeedbackId(task.result.feedback_id);
      }
      setStatus(
        task?.result?.blocked_for_overlap_review
          ? `Agent repair job found overlapping historical logs for ${record.id}. Resolve the conflict rows before the catalog update is applied.`
          : `Agent repair job completed for log ${record.id}. The threat catalog and feedback history were refreshed.`
      );
      navigate("/analyst-feedback");
      setRefreshNonce((value) => value + 1);
    } catch (error) {
      setStatus(error.message || "Unable to run the agent repair job.");
    } finally {
      setBusy(false);
    }
  }

  async function handleUpload(file) {
    if (!file) {
      return;
    }
    setBusy(true);
    setIsUploading(true);
    setPendingUploadRunId(null);
    setSelectedRunId(null);
    setFileReport(null);
    setUploadState(`Uploading and analyzing ${file.name}. Large files can take a while.`);
    setStatus(`Analyzing ${file.name}. The file will appear in File Explorer only after processing is complete.`);
    navigate("/files");
    try {
      const result = await uploadFile(apiUrl("/api/v1/files/upload"), file);
      setPendingUploadRunId(result.run_id);
      setUploadState(`${result.source_file} queued as run #${result.run_id}. Analysis is in progress.`);
      setStatus(`Upload accepted for ${result.source_file}. The app will open the report when run #${result.run_id} completes.`);
      setBusy(false);
    } catch (error) {
      setUploadState(error.message || "Upload failed.");
      setStatus(error.message || "Unable to upload file.");
      setPendingUploadRunId(null);
      setIsUploading(false);
      setBusy(false);
    }
  }

  async function handleDownload(runId) {
    if (!runId) {
      return;
    }
    try {
      const response = await fetch(
        apiUrl(`/api/v1/files/download?run_id=${encodeURIComponent(String(runId))}`)
      );
      if (!response.ok) {
        throw new Error(`Download failed: ${response.status}`);
      }
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `run-${runId}-report.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.URL.revokeObjectURL(url);
      setStatus(`Downloaded full JSON report for run #${runId}.`);
    } catch (error) {
      setStatus(error.message || "Unable to download file report.");
    }
  }

  function handleSelectRun(run) {
    setFileReport(null);
    setSelectedRunId(run.id);
    navigate("/files");
  }

  function openFileInInvestigation(report) {
    setSelectedPatternHash(null);
    setFilters((current) => ({
      ...current,
      runId: report?.run_id || "",
      threatState: "all",
      threatType: "",
      search: ""
    }));
    setPage(1);
    navigate("/");
  }

  function clearFileScope() {
    setSelectedRunId(null);
    setFileReport(null);
    setStatus("File scope cleared. Select another run to inspect its report.");
  }

  async function handleCreatePatternFpTask(pattern) {
    if (!pattern) {
      return;
    }
    setBusy(true);
    try {
      const task = await postJson(apiUrl("/api/v1/pattern-feedback/tasks"), {
        template_hash: pattern.template_hash,
        label: "fp"
      });
      setSelectedTaskId(task.id);
      setStatus(`Pattern review agent created for ${pattern.template_hash}.`);
      navigate("/analyst-feedback");
      setRefreshNonce((value) => value + 1);
    } catch (error) {
      setStatus(error.message || "Unable to create pattern review task.");
    } finally {
      setBusy(false);
    }
  }

  async function handleResolvePatternTask(task, draft) {
    if (!task?.id) {
      return;
    }
    setBusy(true);
    try {
      const eventDecisions = Object.entries(draft.eventDecisions || {})
        .map(([eventId, decision]) => ({
          event_id: Number(eventId),
          decision
        }))
        .filter((item) => Number.isFinite(item.event_id) && ["threat", "non-threat", "not-a-log"].includes(item.decision));
      const result = await postJson(apiUrl(`/api/v1/analyst-tasks/${task.id}/resolve`), {
        notes: draft.notes || undefined,
        pattern_hint: draft.patternHint || undefined,
        threat_type: draft.threatType || undefined,
        exact_pattern: draft.exactPattern || undefined,
        event_decisions: eventDecisions
      });
      setSelectedFeedbackId(result.id);
      setStatus("Threat rule feedback stored and future matching behavior updated.");
      setRefreshNonce((value) => value + 1);
    } catch (error) {
      setStatus(error.message || "Unable to resolve pattern review task.");
    } finally {
      setBusy(false);
    }
  }

  async function handleIterateAnalystTask(task, draft) {
    if (!task?.id) {
      return;
    }
    setBusy(true);
    try {
      const eventDecisions = Object.entries(draft.eventDecisions || {})
        .map(([eventId, decision]) => ({
          event_id: Number(eventId),
          decision
        }))
        .filter(
          (item) =>
            Number.isFinite(item.event_id) &&
            ["threat", "non-threat", "not-a-log", "needs-analyst-review"].includes(item.decision)
        );
      const result = await postJson(apiUrl(`/api/v1/analyst-tasks/${task.id}/iterate`), {
        notes: draft.notes || undefined,
        pattern_hint: draft.patternHint || undefined,
        threat_type: draft.threatType || undefined,
        exact_pattern: draft.exactPattern || undefined,
        event_decisions: eventDecisions
      });
      setSelectedTaskId(result.id);
      setStatus(
        `Agent narrowed the next review batch to ${result.candidate_records?.length || 0} logs for round ${
          result.payload?.review_round || "next"
        }.`
      );
      navigate("/analyst-feedback");
      setRefreshNonce((value) => value + 1);
    } catch (error) {
      setStatus(error.message || "Unable to refine the analyst review task.");
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdateAnalystFeedback(record, draft) {
    if (!record?.id) {
      return;
    }
    setBusy(true);
    try {
      const payload =
        record.target_type === "pattern"
          ? {
              notes: draft.notes || undefined,
              threat_type: draft.threatType || undefined,
              exact_pattern: draft.exactPattern || undefined,
              label: draft.label || undefined,
              status: draft.status || undefined
            }
          : {
              notes: draft.notes || undefined,
              status: draft.status || undefined
            };
      await fetch(apiUrl(`/api/v1/analyst-feedback/${record.id}`), {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      }).then(async (response) => {
        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
          throw new Error(data?.detail || `Request failed: ${response.status}`);
        }
        return data;
      });
      setStatus("Analyst feedback record updated.");
      setRefreshNonce((value) => value + 1);
    } catch (error) {
      setStatus(error.message || "Unable to update analyst feedback.");
    } finally {
      setBusy(false);
    }
  }

  async function handleCleanup(mode) {
    setBusy(true);
    try {
      const data = await postJson(apiUrl("/api/v1/platform-settings/cleanup"), { mode });
      setSettingsState(data);
      if (mode.includes("files")) {
        setSelectedRunId(null);
        setFileReport(null);
      }
      setStatus(`Cleanup completed for ${mode}.`);
      setRefreshNonce((value) => value + 1);
    } catch (error) {
      setStatus(error.message || "Unable to clean platform storage.");
    } finally {
      setBusy(false);
    }
  }

  async function handleBootstrapThreatMemory() {
    setBusy(true);
    try {
      const result = await postJson(apiUrl("/api/v1/memory/bootstrap-threat-catalog"), {});
      setStatus(
        `Threat rule catalog bootstrapped. ${result.total_threat_types} threat types, ${result.created_rules || 0} new regex rules, ${result.created_reviewed_logs || 0} stored reviewed logs.`
      );
      setRefreshNonce((value) => value + 1);
    } catch (error) {
      setStatus(error.message || "Unable to bootstrap threat memory.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="siem-shell">
      <aside className="command-rail">
        <div className="brand-block">
          <span className="brand-kicker">Cyber Ops</span>
          <strong>Sentinel Fabric</strong>
          <p>Streaming log intelligence with analyst-driven learning and full file-level reporting.</p>
        </div>

        <nav className="rail-nav">
          <button
            type="button"
            className={`rail-link ${route === "/" ? "is-active" : ""}`}
            onClick={() => navigate("/")}
          >
            Investigation Queue
          </button>
          <button
            type="button"
            className={`rail-link ${route === "/files" ? "is-active" : ""}`}
            onClick={() => navigate("/files")}
          >
            File Explorer
          </button>
          <button
            type="button"
            className={`rail-link ${route === "/analyst-feedback" ? "is-active" : ""}`}
            onClick={() => navigate("/analyst-feedback")}
          >
            Analyst Feedback
          </button>
          <button
            type="button"
            className={`rail-link ${route === "/settings" ? "is-active" : ""}`}
            onClick={() => navigate("/settings")}
          >
            Settings
          </button>
        </nav>

        <div className="rail-status-card">
          <span>Fabric State</span>
          <strong>{analytics.liveHealth}</strong>
          <p>{connection}</p>
        </div>

        <div className="rail-status-card">
          <span>Analyst Learning</span>
          <strong>Enabled</strong>
          <p>FP suppresses future matching templates. FN promotes future matching templates.</p>
        </div>

        <div className="rail-status-card">
          <span>Analyzed Files</span>
          <strong>{runOptions.length}</strong>
          <p>{fileRuns.length} recorded runs</p>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div>
            <p className="eyebrow">
              {route === "/files"
                ? "File Intelligence Workspace"
                : route === "/analyst-feedback"
                  ? "Analyst Review Center"
                  : route === "/settings"
                    ? "Platform Settings"
                  : "Security Investigation Console"}
            </p>
            <h1>{route === "/files" ? "File Explorer" : route === "/analyst-feedback" ? "Analyst Feedback" : route === "/settings" ? "Settings" : "Threat Monitoring"}</h1>
            <p className="topbar-copy">{status}</p>
          </div>
          <div className="topbar-pills">
            <span className="status-pill">{connection}</span>
            <span className="status-pill accent">Threat rate {Math.round((analytics.threatRate || 0) * 10000) / 100}%</span>
            <span className="status-pill muted">Queued {metrics.queued_events}</span>
          </div>
        </header>

        {route === "/files" ? (
          <FileExplorerWorkspace
            runs={fileRuns}
            selectedRunId={selectedRunId}
            report={fileReport}
            uploadState={uploadState}
            isUploading={isUploading}
            onSelectRun={handleSelectRun}
            onClear={clearFileScope}
            onUpload={handleUpload}
            onDownload={handleDownload}
            onOpenInvestigation={openFileInInvestigation}
          />
        ) : route === "/analyst-feedback" ? (
          <AnalystFeedbackWorkspace
            tasks={analystTasks}
            feedbackRecords={feedbackRecords}
            threatTypes={threatTypes}
            selectedTaskId={selectedTaskId}
            selectedFeedbackId={selectedFeedbackId}
            onSelectTask={setSelectedTaskId}
            onSelectFeedback={setSelectedFeedbackId}
            onIterateTask={handleIterateAnalystTask}
            onResolveTask={handleResolvePatternTask}
            onUpdateFeedback={handleUpdateAnalystFeedback}
            busy={busy}
          />
        ) : route === "/settings" ? (
          <SettingsWorkspace
            settingsState={settingsState}
            busy={busy}
            onCleanup={handleCleanup}
            onBootstrapThreatMemory={handleBootstrapThreatMemory}
          />
        ) : (
          <>
            <MetricStrip metrics={metrics} analytics={analytics} />

            <InvestigationFilters
              filters={filters}
              runOptions={runOptions}
              onChange={handleFilterChange}
              onRefresh={() => setRefreshNonce((value) => value + 1)}
              onReset={() => {
                setFilters({
                  runId: "",
                  threatState: "all",
                  severity: "",
                  threatType: "",
                  search: "",
                  pageSize: 25
                });
                setPage(1);
              }}
            />

            <section className="panel queue-panel">
              <div className="panel-header">
                <h2>Investigation Queue</h2>
                <span>{pageData.total} matching logs</span>
              </div>
              <InvestigationTable
                pageData={pageData}
                threatTypes={threatTypes}
                busy={busy}
                onLaunchReviewAgent={handleLaunchReviewAgent}
                onPageChange={setPage}
              />
            </section>

            <section className="panel patterns-panel wide-panel">
              <div className="panel-header">
                <h2>Threat Rule Catalog</h2>
                <span>{patterns.length} threat families</span>
              </div>
              <PatternExplorer
                patterns={patterns}
                selectedPatternHash={selectedPatternHash}
                busy={busy}
                onSelectPattern={(pattern) => {
                  setSelectedPatternHash(pattern.threat_type);
                  const firstRule = pattern.rules?.[0];
                  setFilters((current) => ({
                    ...current,
                    runId: current.runId,
                    threatType: pattern.threat_type || current.threatType,
                    search: firstRule?.regex || pattern.threat_type || ""
                  }));
                  setPage(1);
                }}
                onOpenFeedback={() => navigate("/analyst-feedback")}
              />
            </section>
          </>
        )}
      </div>
    </div>
  );
}
