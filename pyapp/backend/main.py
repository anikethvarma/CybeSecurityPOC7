import json
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, quote
from uuid import uuid4

from fastapi import BackgroundTasks, Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlmodel import Session, delete, select

from .db import engine, get_session, init_db
from .detection_provider import list_detections as list_node_detections
from .file_ingestion import _attach_run_identity, load_ingest_payloads_from_text
from .log_parser import decode_raw_log
from .memory import make_memory_example, rebuild_fewshot_file
from .models import (
    AgentRun,
    AgentChangeLog,
    AnalystAgentTask,
    AnalystFeedbackRecord,
    BaselineProfile,
    Detection,
    Event,
    Feedback,
    FieldGateProfile,
    FieldWeightProfile,
    MemoryExample,
    PatternTemplate,
    ThreatRule,
    ThreatRuleVersion,
    ThreatTaxonomy,
)
from .pipeline.analyst_agent import CyberAnalystAgent
from .pipeline.contracts import NormalizedLog
from .pipeline.orchestrator import DetectionOrchestrator
from .pipeline.recommendations import get_guidance
from .pipeline.threat_bootstrap import bootstrap_threat_catalog
from .runtime_settings import get_effective_settings, load_runtime_settings, update_runtime_settings
from .schemas import (
    AnalystAgentTaskResponse,
    AnalystFeedbackRecordResponse,
    AnalystFeedbackUpdatePayload,
    FeedbackActionResponse,
    FeedbackPayload,
    FileReportResponse,
    FileUploadResponse,
    FnFeedbackPayload,
    IngestBatchPayload,
    IngestLogPayload,
    LogFeedbackPayload,
    LogFeedbackTaskCreatePayload,
    InvestigationPageResponse,
    InvestigationRecordResponse,
    ImpactedLogResponse,
    AgentFeedbackRepairPayload,
    AgentReclassifyPayload,
    PatternFeedbackTaskCreatePayload,
    PatternFeedbackTaskResolvePayload,
    PatternTemplateResponse,
    PlatformSettingsResponse,
    PlatformMetricsResponse,
    ProgressStepResponse,
    RuntimeSettingsPayload,
    StorageCleanupPayload,
    ThreatCatalogEntryResponse,
    ThreatFindingResponse,
    ThreatRuleResponse,
    TimelineEventResponse,
)
from .settings import settings
from .store import (
    AgentRunStore,
    AgentChangeLogStore,
    AnalystAgentTaskStore,
    AnalystFeedbackRecordStore,
    BaselineProfileStore,
    DetectionStore,
    EventStore,
    FieldGateProfileStore,
    FieldWeightStore,
    FeedbackStore,
    MemoryStore,
    PatternStore,
    ThreatRuleStore,
    ThreatTaxonomyStore,
)

ARCHITECTURE_DIAGRAM = """
[API/File Ingestion]
        |
[Regex Parsing + Normalization]
        |
        v
[Threat Rule Catalog Engine]
        |
        +--> [Regex Rules]
        +--> [Field Gates / Suppressors]
        +--> [Status Code Policies]
        |
        v
[Single Log Embedding Store + Baseline Profiles]
        |
        v
[Threat | Non-Threat | Under Analyst Feedback | Not A Log]
        |
        +--> [SQLite Incident Store]
        +--> [Threat Catalog]
        |
        v
[Single Agent: Low-Confidence Classification + Regex Repair via Ollama]
        |
        v
[Threat Taxonomy + Threat Rule Catalog + Learned Field Weights]
"""

app = FastAPI(title="Cybersecurity Log Intelligence Platform")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
orchestrator = DetectionOrchestrator()
analyst_agent = CyberAnalystAgent()
ANALYST_REVIEW_BATCH_SIZE = 12
ANALYST_REVIEW_MAX_ROUNDS = 4
SYSTEM_AGENT_ACTOR = "system-agent"


@app.on_event("startup")
async def startup():
    Path("pyapp/data").mkdir(parents=True, exist_ok=True)
    Path(settings.input_dir).mkdir(parents=True, exist_ok=True)
    Path(settings.input_processed_dir).mkdir(parents=True, exist_ok=True)
    Path(settings.input_failed_dir).mkdir(parents=True, exist_ok=True)
    Path(settings.frontend_legacy_path).mkdir(parents=True, exist_ok=True)
    Path(settings.vector_metadata_path).parent.mkdir(parents=True, exist_ok=True)
    init_db()
    with Session(engine) as session:
        FieldWeightStore(session).get_or_create(orchestrator.similarity_engine.field_names)


@app.on_event("shutdown")
async def shutdown():
    return None


@app.get("/health")
def health():
    return {
        "status": "ok",
        "queue_depth": orchestrator.metrics_snapshot()["queued_events"],
        "tracked_patterns": orchestrator.metrics_snapshot()["tracked_patterns"],
    }


@app.get("/api/v1/architecture")
def architecture():
    return {"diagram": ARCHITECTURE_DIAGRAM.strip()}


@app.post("/api/v1/memory/bootstrap-threat-catalog")
async def bootstrap_memory_catalog(session=Depends(get_session)):
    seeded = await bootstrap_threat_catalog(orchestrator, session, write_csv=True)
    orchestrator.reload_vector_store()
    return {"status": "ok", "total_threat_types": len(ThreatTaxonomyStore(session).list_names(active_only=False)), **seeded}


@app.get("/api/v1/threat-types", response_model=List[str])
def list_threat_types(session=Depends(get_session)):
    return ThreatTaxonomyStore(session).list_names()


@app.get("/api/v1/threat-catalog", response_model=List[ThreatCatalogEntryResponse])
def list_threat_catalog(limit: int = 500, threat_type: Optional[str] = None, search: Optional[str] = None, session=Depends(get_session)):
    rules = ThreatRuleStore(session).list_rules(limit=limit, threat_type=threat_type, search=search)
    grouped: Dict[str, List[Any]] = {}
    for rule in rules:
        grouped.setdefault(rule.threat_type, []).append(rule)
    response: List[ThreatCatalogEntryResponse] = []
    for name in sorted(grouped.keys()):
        response.append(
            ThreatCatalogEntryResponse(
                threat_type=name,
                attack_kind=(grouped[name][0].attack_kind if grouped[name] else None),
                rules=[_to_threat_rule_response(rule) for rule in grouped[name]],
            )
        )
    return response


@app.get("/api/v1/threat-catalog/{threat_type}", response_model=ThreatCatalogEntryResponse)
def get_threat_catalog_entry(threat_type: str, session=Depends(get_session)):
    rules = ThreatRuleStore(session).get_for_type(threat_type, enabled_only=False)
    if not rules:
        raise HTTPException(status_code=404, detail="Threat type not found in the catalog")
    return ThreatCatalogEntryResponse(
        threat_type=rules[0].threat_type,
        attack_kind=rules[0].attack_kind,
        rules=[_to_threat_rule_response(rule) for rule in rules],
    )


@app.post("/api/v1/ingest/logs", response_model=List[ThreatFindingResponse])
async def ingest_logs(payload: IngestBatchPayload, session=Depends(get_session)):
    if not payload.logs:
        raise HTTPException(status_code=400, detail="Provide at least one log entry")
    return await _run_ingestion(payload.logs, session, source_file="api")


@app.post("/detect", response_model=List[ThreatFindingResponse])
async def detect(payload: Dict[str, Any], session=Depends(get_session)):
    logs = _compat_logs(payload)
    if not logs:
        raise HTTPException(status_code=400, detail="Provide event(s) or raw log")
    return await _run_ingestion(logs, session, source_file="api-compat")


@app.post("/detect/file", response_model=List[ThreatFindingResponse])
async def detect_file(file: UploadFile = File(...), limit: Optional[int] = None, session=Depends(get_session)):
    content = file.file.read().decode("utf-8", errors="ignore")
    logs = load_ingest_payloads_from_text(file.filename or "uploaded.log", content)
    selected = logs if limit is None or limit <= 0 else logs[:limit]
    return await _run_ingestion(selected, session, source_file=file.filename or "uploaded.log")


@app.post("/api/v1/files/upload", response_model=FileUploadResponse)
async def upload_file(background_tasks: BackgroundTasks, file: UploadFile = File(...), limit: Optional[int] = None, session=Depends(get_session)):
    content = file.file.read().decode("utf-8", errors="ignore")
    logs = load_ingest_payloads_from_text(file.filename or "uploaded.log", content)
    selected = logs if limit is None or limit <= 0 else logs[:limit]
    source_file = file.filename or "uploaded.log"
    run = AgentRun(source_file=source_file, run_key=f"api-{uuid4().hex[:12]}", status="running")
    run = AgentRunStore(session).start(run)
    queued_logs = [item.model_copy(deep=True) for item in selected]
    background_tasks.add_task(_process_run_in_background, queued_logs, run.id, source_file)
    source_file = file.filename or "uploaded.log"
    return FileUploadResponse(
        status="accepted",
        source_file=source_file,
        run_id=run.id,
        run_key=run.run_key,
        processed_events=len(selected),
        detections=0,
        report_url=f"/api/v1/files/report?run_id={run.id}",
    )


@app.get("/api/v1/files", response_model=List[AgentRun])
def list_files(limit: int = 100, include_processing: bool = False, session=Depends(get_session)):
    return AgentRunStore(session).list_runs(limit=limit, include_processing=include_processing)


@app.get("/api/v1/records", response_model=InvestigationPageResponse)
def list_records(
    page: int = 1,
    page_size: int = 25,
    source_file: Optional[str] = None,
    run_id: Optional[int] = None,
    threat_state: str = "all",
    severity: Optional[str] = None,
    threat_type: Optional[str] = None,
    search: Optional[str] = None,
    session=Depends(get_session),
):
    page = max(page, 1)
    page_size = min(max(page_size, 10), 100)
    items, total = EventStore(session).list_record_page(
        page=page,
        page_size=page_size,
        source_file=source_file,
        run_id=run_id,
        threat_state=threat_state,
        severity=severity,
        threat_type=threat_type,
        search=search,
    )
    analyst_map = _latest_analyst_feedback_map(
        session,
        [item["event"] for item in items],
        {
            item["detection"].id: item["detection"]
            for item in items
            if item.get("detection") and item["detection"].id is not None
        },
    )
    return InvestigationPageResponse(
        page=page,
        page_size=page_size,
        total=total,
        items=[
            _to_record_response(
                item["event"],
                item.get("detection"),
                item.get("feedback"),
                analyst_map.get(item["event"].id),
            )
            for item in items
        ],
    )


@app.get("/api/v1/files/report", response_model=FileReportResponse)
def file_report(run_id: Optional[int] = None, source_file: Optional[str] = None, session=Depends(get_session)):
    return _build_file_report(session, run_id=run_id, source_file=source_file)


@app.get("/api/v1/files/download")
def download_file_report(run_id: Optional[int] = None, source_file: Optional[str] = None, session=Depends(get_session)):
    report = _build_file_report(session, run_id=run_id, source_file=source_file)
    return JSONResponse(
        content=report.model_dump(),
        headers={"Content-Disposition": f'attachment; filename="run-{report.run_id or "unknown"}-{report.source_file}-report.json"'},
    )


@app.get("/api/v1/threats", response_model=List[ThreatFindingResponse])
def list_threats(
    limit: int = 200,
    threat_type: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    endpoint: Optional[str] = None,
    source_file: Optional[str] = None,
    run_id: Optional[int] = None,
    session=Depends(get_session),
):
    detections = DetectionStore(session).list_detections(
        limit=limit,
        threat_type=threat_type,
        severity=severity,
        source_ip=source_ip,
        endpoint=endpoint,
        source_file=source_file,
        run_id=run_id,
    )
    return [_to_finding_response(item) for item in detections]


@app.get("/detections", response_model=List[Detection])
def list_detections(
    limit: int = 200,
    threat_type: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    endpoint: Optional[str] = None,
    source_file: Optional[str] = None,
    run_id: Optional[int] = None,
    session=Depends(get_session),
):
    return DetectionStore(session).list_detections(
        limit=limit,
        threat_type=threat_type,
        severity=severity,
        source_ip=source_ip,
        endpoint=endpoint,
        source_file=source_file,
        run_id=run_id,
    )


@app.get("/detections/node", response_model=List[Detection])
def list_node(limit: int = 200, threat_type: Optional[str] = None, severity: Optional[str] = None):
    return list_node_detections(limit=limit, threat_type=threat_type, severity=severity)


@app.get("/api/v1/patterns", response_model=List[PatternTemplateResponse])
def list_patterns(limit: int = 200, threat_type: Optional[str] = None, search: Optional[str] = None, session=Depends(get_session)):
    patterns = PatternStore(session).list_patterns(limit=limit, threat_type=threat_type, search=search)
    return [_to_pattern_response(item) for item in patterns]


@app.get("/api/v1/pattern-memory/{template_hash}")
def pattern_memory(template_hash: str, session=Depends(get_session)):
    pattern = PatternStore(session).get_by_hash(template_hash)
    if not pattern:
        raise HTTPException(status_code=404, detail="Pattern not found")
    return {
        "template_hash": template_hash,
        "template_text": pattern.template_text,
        "threat_type": pattern.threat_type,
        "memory_summary": orchestrator.memory_agent.summary(pattern),
        "memory_payload": orchestrator.memory_agent.memory_payload(pattern),
    }


@app.get("/api/v1/timeline", response_model=List[TimelineEventResponse])
def timeline(
    limit: int = 200,
    source_ip: Optional[str] = None,
    endpoint: Optional[str] = None,
    source_file: Optional[str] = None,
    session=Depends(get_session),
):
    events = EventStore(session).list_events(limit=limit, source_ip=source_ip, endpoint=endpoint, source_file=source_file)
    return [_to_timeline_response(item) for item in events]


@app.get("/api/v1/analyst-feedback", response_model=List[AnalystFeedbackRecordResponse])
def list_analyst_feedback(
    limit: int = 200,
    target_type: Optional[str] = None,
    status: Optional[str] = None,
    session=Depends(get_session),
):
    records = AnalystFeedbackRecordStore(session).list_records(limit=limit, target_type=target_type, status=status)
    return [_to_analyst_feedback_response(item, session) for item in records]


@app.patch("/api/v1/analyst-feedback/{feedback_id}", response_model=AnalystFeedbackRecordResponse)
def update_analyst_feedback(feedback_id: int, payload: AnalystFeedbackUpdatePayload, session=Depends(get_session)):
    store = AnalystFeedbackRecordStore(session)
    record = store.get(feedback_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analyst feedback not found")

    update_data = payload.model_dump(exclude_unset=True)
    selected_event_ids = update_data.pop("selected_event_ids", None)
    for field, value in update_data.items():
        setattr(record, field, value)
    if selected_event_ids is not None:
        record.selected_event_ids_json = json.dumps([int(item) for item in selected_event_ids])
    record = store.update(record)

    if record.target_type == "pattern" and record.template_hash:
        PatternStore(session).set_analyst_override(
            template_hash=record.template_hash,
            label=record.label,
            threat_type=record.threat_type,
            analyst=record.analyst,
            notes=record.notes,
            severity=record.severity,
            exact_pattern=record.exact_pattern,
            selected_event_ids=_decode_int_list(record.selected_event_ids_json),
            task_id=record.task_id,
            feedback_id=record.id,
        )
        orchestrator.reload_vector_store()

    return _to_analyst_feedback_response(record, session)


@app.get("/api/v1/analyst-tasks", response_model=List[AnalystAgentTaskResponse])
def list_analyst_tasks(limit: int = 100, status: Optional[str] = None, session=Depends(get_session)):
    tasks = AnalystAgentTaskStore(session).list_tasks(limit=limit, status=status)
    return [_to_analyst_task_response(item, session) for item in tasks]


@app.get("/api/v1/analyst-tasks/{task_id}", response_model=AnalystAgentTaskResponse)
def get_analyst_task(task_id: int, session=Depends(get_session)):
    task = AnalystAgentTaskStore(session).get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Analyst task not found")
    return _to_analyst_task_response(task, session)


@app.post("/api/v1/agent/tasks/reclassify", response_model=AnalystAgentTaskResponse)
def agent_reclassify(payload: AgentReclassifyPayload, session=Depends(get_session)):
    event = EventStore(session).get(payload.event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    detection = DetectionStore(session).get(event.detection_id) if event.detection_id else None
    if not event.template_hash:
        raise HTTPException(status_code=400, detail="Event has no template hash for reclassification")

    records = orchestrator.candidate_records_for_review(session, event.template_hash, root_event_id=event.id, limit=40)
    agent_records = [_record_for_agent(item["event"], item.get("detection")) for item in records]
    task_store = AnalystAgentTaskStore(session)
    task = task_store.add(
        AnalystAgentTask(
            status="running",
            task_type="agent-reclassify",
            title=f"Reclassify low-confidence log #{event.id}",
            prompt="The single agent is classifying a low-confidence log and validating the regex boundary.",
            template_hash=event.template_hash,
            threat_type=event.threat_type or (detection.threat_type if detection else None),
            payload_json=json.dumps({"event_id": event.id, "candidate_event_ids": [item["event_id"] for item in agent_records if item.get("event_id")]}),
        )
    )
    result = analyst_agent.classify_low_confidence(
        trigger_record=_record_for_agent(event, detection),
        candidate_records=agent_records,
        current_rules=[item for item in (_safe_json_object(event.decision_trace).get("rule_hits") or []) if isinstance(item, dict)],
        allowed_threat_types=ThreatTaxonomyStore(session).list_names(),
    )
    task.status = "completed"
    task.result_json = json.dumps(result)
    task_store.update(task)
    if str(result.get("analysis_state") or "") == "threat":
        orchestrator._persist_agent_rule_update(  # noqa: SLF001
            session=session,
            agent_result=result,
            normalized_fields=orchestrator.memory_agent.regex_only_event_view(event),
            rule_signal={"rule_hits": _safe_json_object(event.decision_trace).get("rule_hits") or []},
        )
    return _to_analyst_task_response(task, session)


@app.post("/api/v1/log-feedback", response_model=AnalystFeedbackRecordResponse)
def submit_log_feedback(payload: LogFeedbackPayload, session=Depends(get_session)):
    record, _task = _run_autonomous_feedback_repair(
        session=session,
        event_id=payload.event_id,
        label=payload.label,
        notes=payload.notes,
    )
    return _to_analyst_feedback_response(record, session)


@app.post("/api/v1/agent/tasks/feedback-repair", response_model=AnalystAgentTaskResponse)
def agent_feedback_repair(payload: AgentFeedbackRepairPayload, session=Depends(get_session)):
    existing_feedback = AnalystFeedbackRecordStore(session).get(payload.feedback_id) if payload.feedback_id else None
    _record, task = _run_autonomous_feedback_repair(
        session=session,
        event_id=payload.event_id,
        label=payload.label or (existing_feedback.label if existing_feedback else None),
        notes=payload.notes,
        feedback_id=payload.feedback_id,
        detection_id=payload.detection_id,
    )
    return _to_analyst_task_response(task, session)


@app.post("/api/v1/pattern-feedback/tasks", response_model=AnalystAgentTaskResponse)
def create_pattern_feedback_task(payload: PatternFeedbackTaskCreatePayload, session=Depends(get_session)):
    raise HTTPException(status_code=410, detail="Manual pattern review has been retired. Use /api/v1/log-feedback for autonomous FP/FN repair.")


@app.post("/api/v1/log-feedback/tasks", response_model=AnalystAgentTaskResponse)
def create_log_feedback_task(payload: LogFeedbackTaskCreatePayload, session=Depends(get_session)):
    _record, task = _run_autonomous_feedback_repair(
        session=session,
        event_id=payload.event_id,
        label=payload.label,
        notes=payload.notes,
    )
    return _to_analyst_task_response(task, session)


@app.post("/api/v1/analyst-tasks/{task_id}/resolve", response_model=AnalystFeedbackRecordResponse)
def resolve_analyst_task(task_id: int, payload: PatternFeedbackTaskResolvePayload, session=Depends(get_session)):
    del task_id, payload, session
    raise HTTPException(status_code=410, detail="Manual analyst task resolution has been retired. Submit binary FP/FN feedback through /api/v1/log-feedback.")


@app.post("/api/v1/analyst-tasks/{task_id}/iterate", response_model=AnalystAgentTaskResponse)
def iterate_analyst_task(task_id: int, payload: PatternFeedbackTaskResolvePayload, session=Depends(get_session)):
    del task_id, payload, session
    raise HTTPException(status_code=410, detail="Manual analyst iteration has been retired. The agent now repairs the catalog autonomously.")


@app.post("/api/v1/pattern-feedback/tasks/{task_id}/resolve", response_model=AnalystFeedbackRecordResponse)
def resolve_pattern_feedback_task(task_id: int, payload: PatternFeedbackTaskResolvePayload, session=Depends(get_session)):
    del task_id, payload, session
    raise HTTPException(status_code=410, detail="Manual pattern-review resolution has been retired. Submit binary FP/FN feedback through /api/v1/log-feedback.")


@app.get("/events", response_model=List[Event])
def list_events(
    limit: int = 400,
    only_threats: Optional[bool] = None,
    only_clean: Optional[bool] = None,
    source_ip: Optional[str] = None,
    endpoint: Optional[str] = None,
    source_file: Optional[str] = None,
    run_id: Optional[int] = None,
    session=Depends(get_session),
):
    return EventStore(session).list_events(
        limit=limit,
        only_threats=only_threats,
        only_clean=only_clean,
        source_ip=source_ip,
        endpoint=endpoint,
        source_file=source_file,
        run_id=run_id,
    )


@app.get("/api/v1/metrics", response_model=PlatformMetricsResponse)
def metrics(session=Depends(get_session)):
    return PlatformMetricsResponse(**_build_metrics_snapshot(session))


@app.post("/api/v1/feedback", response_model=Feedback)
def add_feedback(payload: FeedbackPayload, session=Depends(get_session)):
    if payload.label not in {"tp", "fp", "fn"}:
        raise HTTPException(status_code=400, detail="label must be tp|fp|fn")
    feedback = FeedbackStore(session).add_feedback(Feedback(**payload.model_dump()))
    detection = DetectionStore(session).get(payload.detection_id)
    if detection:
        memory = make_memory_example(detection, payload.label, weight=2.0 if payload.label == "fn" else 1.0)
        MemoryStore(session).add_example(memory)
        orchestrator.adjust_pattern_from_feedback(session, detection, payload.label)
        PatternStore(session).set_analyst_override(
            detection.template_hash,
            payload.label,
            threat_type=detection.threat_type,
            analyst=payload.analyst,
            notes=payload.notes,
            severity=detection.severity,
        )
        event_store = EventStore(session)
        event = event_store.get_by_detection(detection.id)
        if event:
            if not event.review_signature:
                event.review_signature = _review_signature_for_event(event)
            if payload.label == "fp":
                event.is_threat = False
                event.threat_type = None
                event.detection_id = None
                event.analysis_state = "non-threat"
                event.analysis_summary = payload.notes or "Marked as false positive."
            elif payload.label == "tp":
                event.is_threat = True
                event.threat_type = detection.threat_type
                event.detection_id = detection.id
                event.analysis_state = "threat"
                event.analysis_summary = payload.notes or "Marked as true positive."
            event.decision_trace = json.dumps(
                {
                    "source": "analyst-feedback",
                    "label": payload.label,
                    "detection_id": detection.id,
                    "analyst": payload.analyst,
                    "notes": payload.notes,
                }
            )
            event_store.update_event(event)
            resolved_threat_types = orchestrator._coerce_threat_types(
                _safe_json_object(detection.decision_trace).get("threat_types"),
                detection.threat_type,
            )
            _upsert_reviewed_event_memory(
                session,
                event,
                reviewed=True,
                analysis_state=event.analysis_state,
                threat_type=detection.threat_type if payload.label != "fp" else "",
                threat_types=resolved_threat_types if payload.label != "fp" else [],
                severity=detection.severity,
                explanation=event.analysis_summary,
                feedback_label=payload.label,
                review_task_id=None,
            )
        AnalystFeedbackRecordStore(session).add(
            AnalystFeedbackRecord(
                target_type="detection",
                target_ref=str(detection.id),
                detection_id=detection.id,
                event_id=event.id if event else None,
                template_hash=detection.template_hash,
                label=payload.label,
                threat_type=detection.threat_type,
                severity=detection.severity,
                analyst=payload.analyst,
                notes=payload.notes,
                metadata_json=json.dumps({"source": "log-feedback"}),
            )
        )
        _refresh_fewshot_memory(session)
        orchestrator.reload_vector_store()
    return feedback


@app.post("/feedback", response_model=Feedback)
def add_feedback_compat(payload: FeedbackPayload, session=Depends(get_session)):
    return add_feedback(payload, session)


@app.post("/feedback/fn", response_model=FeedbackActionResponse)
async def add_fn_feedback(payload: FnFeedbackPayload, session=Depends(get_session)):
    event_store = EventStore(session)
    detection_store = DetectionStore(session)
    target_event = event_store.get(payload.event_id) if payload.event_id is not None else None

    if payload.event_id is not None and not target_event:
        raise HTTPException(status_code=404, detail="Event not found")
    if target_event is not None and target_event.is_threat and target_event.detection_id:
        raise HTTPException(status_code=400, detail="Event is already classified as a threat")
    if target_event is None and not payload.raw and not payload.event:
        raise HTTPException(status_code=400, detail="Provide event_id, raw log, or event JSON")

    if target_event is not None:
        guidance = get_guidance(payload.threat_type)
        explanation = payload.notes or f"Analyst marked this event as a false negative. {guidance['explanation']}"
        evidence = [item for item in [target_event.request, target_event.url, target_event.query] if item]
        detection = detection_store.add_detection(
            Detection(
                observed_at=target_event.event_timestamp or target_event.created_at.isoformat(),
                source_file=target_event.source_file,
                run_id=target_event.run_id,
                line_number=target_event.line_number,
                threat_type=payload.threat_type,
                severity=payload.severity or guidance["severity"],
                confidence=0.95,
                title=f"Analyst Confirmed {payload.threat_type}",
                description=explanation,
                evidence=json.dumps(evidence or [target_event.raw_payload or "analyst-feedback"]),
                matched_patterns=target_event.template_hash or "analyst-feedback",
                mitigation=guidance["action"],
                source_ip=target_event.source_ip,
                hostname=target_event.service_name,
                event_type="security",
                attack_vector="analyst-false-negative",
                impact_assessment=payload.threat_type,
                method=target_event.method,
                status=target_event.status,
                url=target_event.url,
                query=target_event.query,
                user_agent=target_event.user_agent,
                raw_payload=target_event.raw_payload,
                decision_trace=json.dumps(
                    {
                        "source": "analyst-feedback",
                        "label": "fn",
                        "event_id": target_event.id,
                        "analyst": payload.analyst,
                        "notes": payload.notes,
                    }
                ),
                template_hash=target_event.template_hash,
                service_name=target_event.service_name,
                source_engine="analyst-feedback",
            )
        )
        target_event.is_threat = True
        target_event.threat_type = payload.threat_type
        target_event.detection_id = detection.id
        target_event.analysis_state = "threat"
        target_event.analysis_summary = explanation
        if not target_event.review_signature:
            target_event.review_signature = _review_signature_for_event(target_event)
        target_event.decision_trace = json.dumps(
            {
                "source": "analyst-feedback",
                "label": "fn",
                "detection_id": detection.id,
                "analyst": payload.analyst,
                "notes": payload.notes,
            }
        )
        event_store.update_event(target_event)
        FeedbackStore(session).add_feedback(
            Feedback(
                detection_id=detection.id,
                label="fn",
                analyst=payload.analyst,
                notes=payload.notes,
            )
        )
        memory = make_memory_example(detection, "fn", weight=2.0)
        MemoryStore(session).add_example(memory)
        orchestrator.adjust_pattern_from_feedback(session, detection, "fn")
        PatternStore(session).set_analyst_override(
            detection.template_hash,
            "fn",
            threat_type=detection.threat_type,
            analyst=payload.analyst,
            notes=payload.notes,
            severity=payload.severity,
        )
        _upsert_reviewed_event_memory(
            session,
            target_event,
            reviewed=True,
            analysis_state="threat",
            threat_type=payload.threat_type,
            threat_types=[payload.threat_type],
            severity=payload.severity or guidance["severity"],
            explanation=explanation,
            feedback_label="fn",
            review_task_id=None,
        )
        AnalystFeedbackRecordStore(session).add(
            AnalystFeedbackRecord(
                target_type="event",
                target_ref=str(target_event.id),
                detection_id=detection.id,
                event_id=target_event.id,
                template_hash=detection.template_hash,
                label="fn",
                threat_type=payload.threat_type,
                severity=payload.severity or guidance["severity"],
                analyst=payload.analyst,
                notes=payload.notes,
                metadata_json=json.dumps({"source": "log-feedback"}),
            )
        )
        _refresh_fewshot_memory(session)
        orchestrator.reload_vector_store()
        return FeedbackActionResponse(
            status="ok",
            label="fn",
            detection_id=detection.id,
            event_id=target_event.id,
            threat_type=payload.threat_type,
            message="Analyst false negative recorded and event promoted to threat.",
        )

    if payload.raw:
        decoded = decode_raw_log(payload.raw)
        event_json = {
            "request": decoded.get("request", ""),
            "method": decoded.get("method", ""),
            "url": decoded.get("url", ""),
            "query": decoded.get("query", ""),
            "status": decoded.get("status", ""),
            "user_agent": decoded.get("user_agent", ""),
        }
    else:
        event = payload.event or {}
        event_json = {
            "request": event.get("request", ""),
            "method": event.get("method", ""),
            "url": event.get("url", ""),
            "query": event.get("query", ""),
            "status": event.get("status", ""),
            "user_agent": event.get("user_agent", ""),
        }

    example = MemoryExample(
        threat_type=payload.threat_type,
        severity=payload.severity or "Medium",
        label="fn",
        weight=2.0,
        event_json=json.dumps(event_json),
        summary=payload.notes or "",
        source=payload.source or "analyst-feedback",
        detection_id=None,
    )
    MemoryStore(session).add_example(example)
    AnalystFeedbackRecordStore(session).add(
        AnalystFeedbackRecord(
            target_type="memory",
            target_ref=payload.threat_type,
            label="fn",
            threat_type=payload.threat_type,
            severity=payload.severity or "Medium",
            analyst=payload.analyst,
            notes=payload.notes,
            metadata_json=json.dumps({"source": payload.source or "analyst-feedback"}),
        )
    )
    _refresh_fewshot_memory(session)
    return FeedbackActionResponse(
        status="ok",
        label="fn",
        threat_type=payload.threat_type,
        message="Analyst false negative recorded in memory.",
    )


@app.get("/feedback/{detection_id}", response_model=List[Feedback])
def list_feedback(detection_id: int, session=Depends(get_session)):
    return FeedbackStore(session).list_for_detection(detection_id)


@app.post("/memory/rebuild")
def rebuild_memory(session=Depends(get_session)):
    examples = MemoryStore(session).list_examples(limit=1000)
    count = rebuild_fewshot_file(examples, settings.llm_fewshot_path, max_per_threat=20)
    return {"status": "ok", "examples": count, "path": settings.llm_fewshot_path}


@app.get("/agent/runs", response_model=List[AgentRun])
def list_runs(limit: int = 100, session=Depends(get_session)):
    return AgentRunStore(session).list_runs(limit=limit)


@app.get("/runtime/settings")
def get_runtime_settings():
    return {"stored": load_runtime_settings(), "effective": get_effective_settings()}


@app.put("/runtime/settings")
def set_runtime_settings(payload: RuntimeSettingsPayload):
    data = update_runtime_settings(payload.model_dump(exclude_none=True))
    return {"status": "ok", "effective": data}


@app.get("/api/v1/platform-settings", response_model=PlatformSettingsResponse)
def get_platform_settings(session=Depends(get_session)):
    return PlatformSettingsResponse(
        runtime={"stored": load_runtime_settings(), "effective": get_effective_settings()},
        storage=_storage_snapshot(session),
    )


@app.post("/api/v1/platform-settings/cleanup", response_model=PlatformSettingsResponse)
def cleanup_platform_storage(payload: StorageCleanupPayload, session=Depends(get_session)):
    mode = str(payload.mode or "").strip().lower()
    if mode not in {"files-only", "memory-only", "files-and-memory"}:
        raise HTTPException(status_code=400, detail="mode must be files-only, memory-only, or files-and-memory")
    if "files" in mode:
        _clear_runtime_files()
        _clear_runtime_database(session)
    if "memory" in mode:
        _clear_memory_database(session)
        orchestrator.vector_store.clear()
        orchestrator.log_memory_store.clear()
        orchestrator.incident_episode_store.clear()
        if Path(settings.llm_fewshot_path).exists():
            Path(settings.llm_fewshot_path).write_text(json.dumps({"examples": []}, indent=2), encoding="utf-8")
    orchestrator.reload_vector_store()
    return PlatformSettingsResponse(
        runtime={"stored": load_runtime_settings(), "effective": get_effective_settings()},
        storage=_storage_snapshot(session),
    )


def _refresh_fewshot_memory(session) -> None:
    examples = MemoryStore(session).list_examples(limit=1000)
    rebuild_fewshot_file(examples, settings.llm_fewshot_path, max_per_threat=20)


def _run_stage_note(stage: str, payload: Dict[str, Any]) -> str:
    line_number = payload.get("line_number")
    event_id = payload.get("event_id")
    if stage == "run.started":
        return f"Started analysis for {payload.get('source_file') or 'api'}."
    if stage == "file.parsed":
        return f"Parsed {payload.get('total_logs') or 0} logs from {payload.get('source_file') or 'api'}."
    if stage == "event.normalized":
        return f"Normalizing log line {line_number or '?'}."
    if stage == "rules.evaluated":
        return f"Evaluated threat rules for line {line_number or '?'}."
    if stage == "review_memory.exact_hit":
        return f"Applied reviewed exact-match feedback for line {line_number or '?'}."
    if stage == "review_memory.template_hit":
        return f"Reused reviewed template feedback for line {line_number or '?'}."
    if stage == "review_memory.vector_checked":
        return f"Checked reviewed vector memory for line {line_number or '?'}."
    if stage == "anomaly.scored":
        return f"Scored anomaly for line {line_number or '?'}."
    if stage == "agent.started":
        return f"Escalated line {line_number or '?'} to LLM analysis."
    if stage == "agent.completed":
        return f"LLM analysis finished for line {line_number or '?'}."
    if stage == "taxonomy.created":
        return f"Created threat type {payload.get('threat_type') or 'new-threat'}."
    if stage == "rule.updated":
        return f"Updated catalog rule for {payload.get('threat_type') or 'threat'}."
    if stage == "event.persisted":
        return f"Stored event {event_id or '?'} as {payload.get('analysis_state') or 'non-threat'}."
    if stage == "run.completed":
        return (
            f"Completed analysis for {payload.get('source_file') or 'api'}: "
            f"{payload.get('processed_events') or 0} events, {payload.get('detections') or 0} threats."
        )
    if stage == "run.failed":
        return f"Analysis failed: {payload.get('error') or 'Unknown error'}"
    return str(payload.get("detail") or stage)


def _emit_run_progress(run_id: Optional[int], stage: str, source_file: Optional[str] = None, **payload: Any) -> None:
    record = {"stage": stage, "run_id": run_id, "source_file": source_file}
    record.update({key: value for key, value in payload.items() if value is not None})
    print(json.dumps(record, separators=(",", ":"), default=str), flush=True)
    if run_id is None:
        return
    note = _run_stage_note(stage, {**payload, "source_file": source_file})
    with Session(engine) as progress_session:
        run = AgentRunStore(progress_session).get(int(run_id))
        if not run:
            return
        run.notes = note
        progress_session.add(run)
        progress_session.commit()


def _make_run_progress_hook(run_id: Optional[int], source_file: Optional[str]) -> Callable[..., None]:
    def _hook(stage: str, **payload: Any) -> None:
        _emit_run_progress(run_id, stage, source_file, **payload)

    return _hook


async def _run_ingestion_with_run(logs: List[IngestLogPayload], session, source_file: Optional[str] = None):
    run = AgentRun(source_file=source_file, run_key=f"api-{uuid4().hex[:12]}", status="running")
    run = AgentRunStore(session).start(run)
    try:
        progress_hook = _make_run_progress_hook(run.id, source_file or "api")
        progress_hook("run.started")
        _attach_run_identity(logs, run.id, run.run_key, source_file or "api")
        progress_hook("file.parsed", total_logs=len(logs))
        findings = await orchestrator.process_batch(logs, session, progress_callback=progress_hook)
        run.processed_events = len(logs)
        run.detections = len(findings)
        run.status = "completed"
        AgentRunStore(session).finish(run)
        progress_hook(
            "run.completed",
            processed_events=run.processed_events,
            detections=run.detections,
        )
        responses = [ThreatFindingResponse(**orchestrator.build_finding_payload(item["finding"])) for item in findings]
        return run, responses
    except HTTPException as exc:
        run.status = "failed"
        run.notes = str(exc.detail)
        AgentRunStore(session).finish(run)
        _emit_run_progress(run.id, "run.failed", source_file or "api", error=str(exc.detail))
        raise
    except Exception as exc:
        run.status = "failed"
        run.notes = str(exc)
        AgentRunStore(session).finish(run)
        _emit_run_progress(run.id, "run.failed", source_file or "api", error=str(exc))
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc


async def _process_run_in_background(logs: List[IngestLogPayload], run_id: int, source_file: Optional[str] = None):
    with Session(engine) as session:
        run = AgentRunStore(session).get(run_id)
        if not run:
            return
        try:
            progress_hook = _make_run_progress_hook(run.id, source_file or "api")
            progress_hook("run.started")
            _attach_run_identity(logs, run.id, run.run_key, source_file or "api")
            progress_hook("file.parsed", total_logs=len(logs))
            findings = await orchestrator.process_batch(logs, session, progress_callback=progress_hook)
            run.processed_events = len(logs)
            run.detections = len(findings)
            run.status = "completed"
            AgentRunStore(session).finish(run)
            progress_hook(
                "run.completed",
                processed_events=run.processed_events,
                detections=run.detections,
            )
        except HTTPException as exc:
            run.status = "failed"
            run.notes = str(exc.detail)
            AgentRunStore(session).finish(run)
            _emit_run_progress(run.id, "run.failed", source_file or "api", error=str(exc.detail))
        except Exception as exc:
            run.status = "failed"
            run.notes = str(exc)
            AgentRunStore(session).finish(run)
            _emit_run_progress(run.id, "run.failed", source_file or "api", error=str(exc))


async def _run_ingestion(logs: List[IngestLogPayload], session, source_file: Optional[str] = None) -> List[ThreatFindingResponse]:
    _, responses = await _run_ingestion_with_run(logs, session, source_file=source_file)
    return responses


def _compat_logs(payload: Dict[str, Any]) -> List[IngestLogPayload]:
    events = payload.get("events") or []
    if not events and payload.get("event"):
        events = [payload.get("event")]
    if not events and payload.get("raw"):
        events = [{"raw": payload.get("raw")}]

    logs: List[IngestLogPayload] = []
    for event in events:
        logs.append(
            IngestLogPayload(
                raw=event.get("raw"),
                endpoint=event.get("endpoint") or event.get("url"),
                method=event.get("method"),
                query_string=event.get("query"),
                payload=event.get("payload"),
                status_code=_safe_int(event.get("status")),
                user_agent=event.get("user_agent"),
                source_ip=event.get("source_ip"),
                service_name=event.get("service_name"),
                headers=event.get("headers") or {},
                metadata=event.get("metadata") or {},
            )
        )
    return logs


def _to_finding_response(detection: Detection) -> ThreatFindingResponse:
    return ThreatFindingResponse(**orchestrator.build_finding_payload(detection))


def _to_pattern_response(pattern) -> PatternTemplateResponse:
    metadata = _safe_json_object(pattern.metadata_json)
    analyst_override = metadata.get("analyst_override") if isinstance(metadata.get("analyst_override"), dict) else {}
    return PatternTemplateResponse(
        id=pattern.id,
        template_hash=pattern.template_hash,
        template_text=pattern.template_text,
        threat_type=pattern.threat_type,
        confidence=float(pattern.confidence or 0.0),
        hit_count=pattern.hit_count,
        service_name=pattern.service_name,
        endpoint=pattern.endpoint,
        method=pattern.method,
        source=pattern.source,
        updated_at=pattern.updated_at,
        analyst_override=analyst_override,
        memory_summary=orchestrator.memory_agent.summary(pattern),
    )


def _to_threat_rule_response(rule) -> ThreatRuleResponse:
    return ThreatRuleResponse(
        id=rule.id,
        threat_type=rule.threat_type,
        attack_kind=rule.attack_kind,
        target_field=rule.target_field,
        regex=rule.regex,
        flags=rule.flags,
        enabled=bool(rule.enabled),
        field_weights=_safe_json_object(rule.field_weights_json),
        required_conditions=_safe_json_list(rule.required_conditions_json),
        suppressor_conditions=_safe_json_list(rule.suppressor_conditions_json),
        status_code_policy=_safe_json_object(rule.status_code_policy_json),
        validation_stats=_safe_json_object(rule.validation_stats_json),
        last_validated_at=rule.last_validated_at,
        updated_at=rule.updated_at,
        metadata=_safe_json_object(rule.metadata_json),
    )


def _to_timeline_response(event: Event) -> TimelineEventResponse:
    return TimelineEventResponse(
        id=event.id,
        timestamp=event.event_timestamp or event.created_at.isoformat(),
        source_ip=event.source_ip or "",
        endpoint=event.url or "",
        threat_type=event.threat_type,
        status_code=event.status,
        service_name=event.service_name,
        template_hash=event.template_hash,
        detection_id=event.detection_id,
        source_file=event.source_file,
        is_threat=event.is_threat,
    )


def _review_signature_for_event(event: Event) -> str:
    if event.review_signature:
        return str(event.review_signature)
    return orchestrator.review_signature(orchestrator.memory_agent.regex_only_event_view(event))


def _event_memory_vectors(event: Event) -> tuple[Dict[str, Any], Dict[str, List[float]], List[float]]:
    normalized_fields = orchestrator.memory_agent.regex_only_event_view(event)
    field_vectors = orchestrator.similarity_engine.build_field_vectors(normalized_fields)
    aggregate_vector = orchestrator.similarity_engine.aggregate_vector(field_vectors)
    return normalized_fields, field_vectors, aggregate_vector


def _upsert_reviewed_event_memory(
    session,
    event: Event,
    *,
    reviewed: bool,
    analysis_state: str,
    threat_type: Optional[str],
    threat_types: Optional[List[str]],
    severity: Optional[str],
    explanation: Optional[str],
    exact_pattern: Optional[str] = None,
    feedback_label: Optional[str] = None,
    review_task_id: Optional[int] = None,
) -> None:
    if event.id is None:
        return
    existing = orchestrator.log_memory_store.find_by_event_id(int(event.id))
    normalized_fields, field_vectors, aggregate_vector = _event_memory_vectors(event)
    vector = existing.get("vector") if isinstance(existing, dict) and isinstance(existing.get("vector"), list) else aggregate_vector
    if not vector:
        return
    review_signature = _review_signature_for_event(event)
    if not event.review_signature:
        event.review_signature = review_signature
        session.add(event)
        session.commit()
        session.refresh(event)
    metadata = {
        "event_id": event.id,
        "run_id": event.run_id,
        "source_file": event.source_file,
        "analysis_state": analysis_state,
        "threat_type": threat_type or "",
        "threat_types": threat_types or ([] if not threat_type else [threat_type]),
        "template_hash": event.template_hash or "",
        "review_signature": review_signature,
        "reviewed": bool(reviewed),
        "severity": severity or "",
        "source": "reviewed-log-memory" if reviewed else (str(existing.get("source") or "log-embedding") if existing else "log-embedding"),
        "explanation": explanation or "",
        "normalized_log": normalized_fields,
        "field_vectors": field_vectors or (existing.get("field_vectors") if isinstance(existing, dict) else {}) or {},
        "rule_hits": _safe_json_object(event.decision_trace).get("rule_hits") if event.decision_trace else [],
        "feedback_label": feedback_label or "",
        "exact_pattern": exact_pattern or "",
        "review_task_id": review_task_id,
        "updated_at": datetime.utcnow().isoformat(),
    }
    orchestrator.log_memory_store.add(f"event:{event.id}", vector, metadata)


def _normalize_task_payload_result(task: AnalystAgentTask, payload: Dict[str, Any], result: Dict[str, Any], session) -> tuple[Dict[str, Any], Dict[str, Any]]:
    normalized_payload = dict(payload or {})
    normalized_result = dict(result or {})
    root_event_id = _safe_int(
        normalized_payload.get("root_event_id")
        or normalized_result.get("root_event_id")
        or normalized_payload.get("event_id")
        or normalized_result.get("event_id")
    )
    root_event = EventStore(session).get(root_event_id) if root_event_id else None
    review_signature = (
        str(normalized_payload.get("review_signature") or normalized_result.get("review_signature") or "").strip()
        or (str(root_event.review_signature).strip() if root_event and root_event.review_signature else "")
    )
    origin = str(
        normalized_result.get("origin")
        or normalized_payload.get("origin")
        or ("auto-llm" if task.task_type == "agent-llm-analysis" else "manual-analyst")
    )
    normalized_payload.setdefault("origin", origin)
    normalized_result.setdefault("origin", origin)
    if root_event_id:
        normalized_payload.setdefault("root_event_id", root_event_id)
        normalized_result.setdefault("root_event_id", root_event_id)
    if review_signature:
        normalized_payload.setdefault("review_signature", review_signature)
        normalized_result.setdefault("review_signature", review_signature)
    llm_trigger_reason = normalized_result.get("llm_trigger_reason") or normalized_payload.get("llm_trigger_reason")
    if llm_trigger_reason:
        normalized_payload.setdefault("llm_trigger_reason", llm_trigger_reason)
        normalized_result.setdefault("llm_trigger_reason", llm_trigger_reason)
    normalized_result.setdefault("validation_stats", normalized_result.get("validation_stats") or normalized_payload.get("validation_stats") or {})
    normalized_result.setdefault(
        "catalog_change",
        normalized_result.get("catalog_change")
        or {
            "current_rule": normalized_result.get("current_rule") or normalized_payload.get("current_rule") or {},
            "updated_rule": normalized_result.get("updated_rule") or {},
        },
    )
    normalized_result.setdefault("impacted_logs", normalized_result.get("impacted_logs") or [])
    return normalized_payload, normalized_result


def _to_record_response(
    event: Event,
    detection: Optional[Detection],
    feedback: Optional[Feedback],
    analyst_feedback: Optional[AnalystFeedbackRecord] = None,
) -> InvestigationRecordResponse:
    normalized_log = orchestrator.memory_agent.regex_only_event_view(event)
    decision_trace = _safe_json_object(detection.decision_trace if detection and detection.decision_trace else event.decision_trace)
    threat_types = orchestrator._coerce_threat_types(
        decision_trace.get("threat_types"),
        event.threat_type or (detection.threat_type if detection else None),
    )
    return InvestigationRecordResponse(
        id=event.id,
        detection_id=event.detection_id,
        run_id=event.run_id,
        timestamp=event.event_timestamp or event.created_at.isoformat(),
        source_file=event.source_file,
        line_number=event.line_number,
        source_ip=event.source_ip or "",
        endpoint=event.url or "",
        method=event.method,
        status_code=event.status,
        service_name=event.service_name,
        is_threat=bool(event.is_threat),
        threat_type=event.threat_type or (detection.threat_type if detection else None),
        threat_types=threat_types,
        severity=detection.severity if detection else None,
        confidence=float(detection.confidence or 0.0) if detection and detection.confidence is not None else None,
        detection_source=detection.source_engine if detection else None,
        analyst_verdict=feedback.label if feedback else (analyst_feedback.label if analyst_feedback else None),
        analyst_notes=feedback.notes if feedback else (analyst_feedback.notes if analyst_feedback else None),
        template_hash=event.template_hash,
        review_signature=event.review_signature or _review_signature_for_event(event),
        title=detection.title if detection else None,
        explanation=detection.description if detection else None,
        recommended_action=detection.mitigation if detection else None,
        evidence=orchestrator._deserialize_evidence(detection.evidence) if detection else [],
        request=event.request,
        query=event.query,
        user_agent=event.user_agent,
        raw_log=_extract_raw_log(detection.raw_payload if detection and detection.raw_payload else event.raw_payload),
        raw_payload=detection.raw_payload if detection and detection.raw_payload else event.raw_payload,
        normalized_log=normalized_log,
        feedback_json=_feedback_json_summary(analyst_feedback) if analyst_feedback else {},
        analysis_state=event.analysis_state or ("threat" if event.is_threat else "non-threat"),
        review_task_id=event.review_task_id,
        anomaly_score=event.anomaly_score,
        analysis_summary=event.analysis_summary,
        rule_hits=decision_trace.get("rule_hits") if isinstance(decision_trace.get("rule_hits"), list) else [],
        field_contributions=decision_trace.get("field_contributions") if isinstance(decision_trace.get("field_contributions"), dict) else {},
        gate_results=decision_trace.get("gate_results") if isinstance(decision_trace.get("gate_results"), dict) else {},
        suppressor_results=decision_trace.get("suppressor_results") if isinstance(decision_trace.get("suppressor_results"), dict) else {},
        neighbor_matches=decision_trace.get("neighbor_matches") if isinstance(decision_trace.get("neighbor_matches"), list) else [],
        review_status=decision_trace.get("review_status") if isinstance(decision_trace.get("review_status"), dict) else {},
    )


def _build_file_report(session, run_id: Optional[int] = None, source_file: Optional[str] = None) -> FileReportResponse:
    run = AgentRunStore(session).get(run_id) if run_id is not None else None
    resolved_source_file = source_file or (run.source_file if run else None)
    if not resolved_source_file:
        raise HTTPException(status_code=400, detail="Provide run_id or source_file")
    items, total = EventStore(session).list_record_page(
        page=1,
        page_size=100000,
        source_file=resolved_source_file if run is None else None,
        run_id=run.id if run else None,
        threat_state="all",
        severity=None,
        search=None,
    )
    analyst_map = _latest_analyst_feedback_map(
        session,
        [item["event"] for item in items],
        {
            item["detection"].id: item["detection"]
            for item in items
            if item.get("detection") and item["detection"].id is not None
        },
    )
    records = [
        _to_record_response(
            item["event"],
            item.get("detection"),
            item.get("feedback"),
            analyst_map.get(item["event"].id),
        )
        for item in items
    ]
    if run is None and resolved_source_file:
        runs = [
            item
            for item in AgentRunStore(session).list_runs(limit=500)
            if Path(item.source_file or "").name == Path(resolved_source_file).name
        ]
        run = runs[0] if runs else None
    threats = [item for item in records if item.analysis_state == "threat"]
    under_review = [item for item in records if item.analysis_state == "under-analyst-feedback"]
    not_a_log = [item for item in records if item.analysis_state == "not-a-log"]
    related_feedback = [
        _to_analyst_feedback_response(item, session)
        for item in AnalystFeedbackRecordStore(session).list_related(
            event_ids=[record.id for record in records],
            detection_ids=[record.detection_id for record in records if record.detection_id is not None],
            template_hashes=[record.template_hash for record in records if record.template_hash],
            limit=2000,
        )
    ]
    return FileReportResponse(
        source_file=resolved_source_file or "unknown",
        generated_at=datetime.utcnow().isoformat(),
        total_records=total,
        total_threats=len(threats),
        total_non_threats=max(total - len(threats) - len(under_review) - len(not_a_log), 0),
        total_under_review=len(under_review),
        total_not_a_log=len(not_a_log),
        run_id=run.id if run else None,
        run_status=run.status if run else None,
        processed_events=run.processed_events if run else total,
        detections=run.detections if run else len(threats),
        threats=[
            ThreatFindingResponse(
                id=item.detection_id,
                threat_type=item.threat_type or "",
                threat_types=item.threat_types or ([item.threat_type] if item.threat_type else []),
                confidence=float(item.confidence or 0.0),
                evidence=item.evidence,
                source_ip=item.source_ip,
                endpoint=item.endpoint,
                timestamp=item.timestamp,
                explanation=item.explanation or "",
                recommended_action=item.recommended_action or "",
                severity=item.severity,
                service_name=item.service_name,
                template_hash=item.template_hash,
                detection_source=item.detection_source,
                source_file=item.source_file,
                rule_hits=item.rule_hits,
                field_contributions=item.field_contributions,
                gate_results=item.gate_results,
                suppressor_results=item.suppressor_results,
                neighbor_matches=item.neighbor_matches,
                review_status=item.review_status,
            )
            for item in threats
        ],
        normalized_logs=[record.normalized_log for record in records],
        records=records,
        analyst_feedback=related_feedback,
    )


def _build_metrics_snapshot(session) -> Dict[str, Any]:
    runtime = orchestrator.metrics_snapshot()
    event_store = EventStore(session)
    processed_events = event_store.count_all()
    detections = event_store.count_threats()
    reviewed_log_count = orchestrator.log_memory_store.count()
    threat_rules = len(ThreatRuleStore(session).list_rules(limit=5000, enabled_only=False))
    return {
        "processed_events": processed_events,
        "detections": detections,
        "llm_calls": runtime["llm_calls"],
        "llm_ratio": runtime["llm_ratio"],
        "tracked_patterns": threat_rules,
        "queued_events": runtime["queued_events"],
        "embeddings_generated": max(reviewed_log_count, runtime["embeddings_generated"]),
        "template_cache_hits": runtime["template_cache_hits"],
        "recent_incidents": event_store.count_recent_threats(settings.recent_window_seconds),
        "under_review": event_store.count_by_state("under-analyst-feedback"),
        "not_a_log": event_store.count_by_state("not-a-log"),
        "reviewed_memory_items": runtime.get("reviewed_memory_items", 0),
        "reviewed_log_vectors": runtime.get("reviewed_log_vectors", reviewed_log_count),
        "threat_rules": threat_rules,
    }


def _to_analyst_feedback_response(record: AnalystFeedbackRecord, session=None) -> AnalystFeedbackRecordResponse:
    metadata = _safe_json_object(record.metadata_json)
    impacted_logs = _deserialize_impacted_logs(metadata.get("impacted_logs"), session)
    return AnalystFeedbackRecordResponse(
        id=record.id,
        created_at=record.created_at,
        updated_at=record.updated_at,
        status=record.status,
        target_type=record.target_type,
        target_ref=record.target_ref,
        detection_id=record.detection_id,
        event_id=record.event_id,
        template_hash=record.template_hash,
        label=record.label,
        threat_type=record.threat_type,
        severity=record.severity,
        analyst=record.analyst,
        notes=record.notes,
        exact_pattern=record.exact_pattern,
        selected_event_ids=_decode_int_list(record.selected_event_ids_json),
        task_id=record.task_id,
        metadata=metadata,
        progress=_deserialize_progress(metadata.get("progress")),
        impacted_logs=impacted_logs,
    )


def _feedback_json_summary(record: Optional[AnalystFeedbackRecord]) -> Dict[str, Any]:
    if not record:
        return {}
    metadata = _safe_json_object(record.metadata_json)
    regex_patterns = metadata.get("regex_patterns") if isinstance(metadata.get("regex_patterns"), list) else []
    attack_kinds = metadata.get("attack_kinds") if isinstance(metadata.get("attack_kinds"), list) else []
    threat_types = metadata.get("threat_types") if isinstance(metadata.get("threat_types"), list) else []
    return {
        "id": record.id,
        "label": record.label,
        "status": record.status,
        "threat_type": record.threat_type,
        "severity": record.severity,
        "exact_pattern": record.exact_pattern,
        "metadata": {
            "memory_boundary": metadata.get("memory_boundary"),
            "regex_patterns": regex_patterns,
            "attack_kinds": attack_kinds,
            "threat_types": threat_types,
            "validation_stats": metadata.get("validation_stats") if isinstance(metadata.get("validation_stats"), dict) else {},
        },
    }


def _to_analyst_task_response(task: AnalystAgentTask, session) -> AnalystAgentTaskResponse:
    payload, result = _normalize_task_payload_result(task, _safe_json_object(task.payload_json), _safe_json_object(task.result_json), session)
    candidate_ids = _decode_int_list(json.dumps(payload.get("candidate_event_ids", [])))
    records = _records_for_event_ids(session, candidate_ids) if candidate_ids else (
        EventStore(session).list_records_for_template(task.template_hash, limit=40) if task.template_hash else []
    )
    analyst_map = _latest_analyst_feedback_map(
        session,
        [item["event"] for item in records],
        {
            item["detection"].id: item["detection"]
            for item in records
            if item.get("detection") and item["detection"].id is not None
        },
    )
    return AnalystAgentTaskResponse(
        id=task.id,
        created_at=task.created_at,
        updated_at=task.updated_at,
        status=task.status,
        task_type=task.task_type,
        title=task.title,
        prompt=task.prompt,
        template_hash=task.template_hash,
        threat_type=task.threat_type,
        analyst=task.analyst,
        notes=task.notes,
        candidate_records=[
            _to_record_response(
                item["event"],
                item.get("detection"),
                item.get("feedback"),
                analyst_map.get(item["event"].id),
            )
            for item in records
        ],
        payload=payload,
        result=result,
        progress=_task_progress(task, payload, result),
        impacted_logs=_deserialize_impacted_logs(result.get("impacted_logs"), session),
    )


def _iterate_analyst_task(task_id: int, payload: PatternFeedbackTaskResolvePayload, session):
    task_store = AnalystAgentTaskStore(session)
    task = task_store.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Analyst task not found")
    if task.status == "completed":
        raise HTTPException(status_code=400, detail="Analyst task is already completed")
    if not task.template_hash:
        raise HTTPException(status_code=400, detail="Analyst task has no template hash")

    task_payload = _safe_json_object(task.payload_json)
    current_round = max(int(task_payload.get("review_round") or 1), 1)
    if current_round >= ANALYST_REVIEW_MAX_ROUNDS:
        raise HTTPException(status_code=400, detail="The analyst review loop reached the maximum refinement rounds. Resolve the task with the best current regex candidate.")
    label = str(task_payload.get("label") or "fp").lower()
    explicit_decisions = _explicit_event_decisions(payload)
    decision_history = _load_decision_history(task_payload.get("decision_history"))
    decision_history.update(explicit_decisions)
    pattern_hint = (payload.pattern_hint or task_payload.get("pattern_hint") or payload.notes or task.notes or "").strip()

    all_candidate_event_ids = _decode_int_list(json.dumps(task_payload.get("all_candidate_event_ids") or task_payload.get("candidate_event_ids") or []))
    all_records = _records_for_event_ids(session, all_candidate_event_ids) if all_candidate_event_ids else []
    agent_records = [_record_for_agent(item["event"], item.get("detection")) for item in all_records]
    pattern = PatternStore(session).get_by_hash(task.template_hash)
    memory_context = dict(task_payload.get("memory_context") or {})
    if pattern:
        memory_context["pattern_summary"] = orchestrator.memory_agent.summary(pattern)
    memory_context["decision_history"] = decision_history
    memory_context["review_round"] = current_round
    memory_context["allowed_threat_types"] = ThreatTaxonomyStore(session).list_names()

    refined = analyst_agent.refine(
        review_label=label,
        template_hash=task.template_hash,
        template_text=str(task_payload.get("template_text") or task.template_hash),
        threat_type=payload.threat_type or task.threat_type or (pattern.threat_type if pattern else None),
        candidate_records=agent_records,
        memory_context=memory_context,
        analyst_hint=pattern_hint,
        prior_event_decisions=decision_history,
    )
    focus_event_ids = _decode_int_list(json.dumps(refined.get("focus_event_ids") or []))
    next_candidate_ids = _candidate_batch(
        all_candidate_event_ids,
        decision_history,
        focus_event_ids=focus_event_ids,
        limit=ANALYST_REVIEW_BATCH_SIZE,
        root_event_id=task_payload.get("root_event_id"),
    )

    task_payload["candidate_event_ids"] = next_candidate_ids
    task_payload["all_candidate_event_ids"] = all_candidate_event_ids
    task_payload["decision_history"] = {str(key): value for key, value in sorted(decision_history.items())}
    task_payload["pattern_hint"] = pattern_hint
    task_payload["analysis"] = _merge_agent_analysis(task_payload.get("analysis"), refined)
    next_round = current_round + 1
    if next_round > ANALYST_REVIEW_MAX_ROUNDS:
        next_candidate_ids = []
    task_payload["review_round"] = next_round
    task_payload["final_resolution_required"] = next_round > ANALYST_REVIEW_MAX_ROUNDS or not next_candidate_ids
    task_payload["progress"] = _iterative_task_progress(
        task,
        candidate_total=len(all_candidate_event_ids),
        decision_history=decision_history,
        next_candidate_ids=next_candidate_ids,
        refined=task_payload["analysis"],
        review_round=next_round,
        max_rounds=ANALYST_REVIEW_MAX_ROUNDS,
    )

    task.analyst = payload.analyst or task.analyst
    task.notes = payload.notes or task.notes
    task.payload_json = json.dumps(task_payload)
    task_store.update(task)
    return _to_analyst_task_response(task, session)


def _resolve_analyst_task(task_id: int, payload: PatternFeedbackTaskResolvePayload, session):
    task_store = AnalystAgentTaskStore(session)
    task = task_store.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Analyst task not found")
    if task.status == "completed":
        raise HTTPException(status_code=400, detail="Analyst task is already completed")
    if not task.template_hash:
        raise HTTPException(status_code=400, detail="Analyst task has no template hash")
    if task.task_type.startswith("agent-feedback-repair-"):
        return _resolve_agent_feedback_repair_task(task, payload, session)

    task_payload = _safe_json_object(task.payload_json)
    label = str(task_payload.get("label") or "fp").lower()
    selected_event_ids = sorted({int(item) for item in payload.selected_event_ids})
    if label == "fp" and selected_event_ids and not (payload.exact_pattern or "").strip():
        raise HTTPException(status_code=400, detail="Provide exact_pattern when keeping related threat logs in an FP review")

    pattern = PatternStore(session).get_by_hash(task.template_hash)
    if not pattern:
        raise HTTPException(status_code=404, detail="Pattern not found")

    candidate_event_ids = _decode_int_list(json.dumps(task_payload.get("candidate_event_ids", [])))
    all_candidate_event_ids = _decode_int_list(json.dumps(task_payload.get("all_candidate_event_ids") or candidate_event_ids))
    agent_analysis = task_payload.get("analysis") if isinstance(task_payload.get("analysis"), dict) else {}
    root_event = EventStore(session).get(int(task_payload.get("root_event_id"))) if task_payload.get("root_event_id") else None
    root_detection = DetectionStore(session).get(int(task_payload.get("root_detection_id"))) if task_payload.get("root_detection_id") else None
    threat_type = payload.threat_type or task.threat_type or pattern.threat_type
    pattern_override = _safe_json_object(pattern.metadata_json).get("analyst_override")
    severity = payload.severity or (pattern_override.get("severity") if isinstance(pattern_override, dict) else None)
    if not severity:
        severity = root_detection.severity if root_detection else "High"
    decision_history = _load_decision_history(task_payload.get("decision_history"))
    explicit_decisions = _explicit_event_decisions(payload)
    decision_history.update(explicit_decisions)
    event_decision_map = dict(decision_history)
    if not event_decision_map:
        event_decision_map = _event_decision_map(payload, task_payload)
    if candidate_event_ids and agent_analysis.get("ambiguity") and not event_decision_map:
        raise HTTPException(status_code=400, detail="Agent marked the pattern as ambiguous. Please label the related logs as threat or non-threat.")

    if not event_decision_map and selected_event_ids:
        event_decision_map = {event_id: "threat" for event_id in selected_event_ids}
    if not event_decision_map and root_event and root_event.id is not None:
        default_decision = "non-threat" if label == "fp" else "threat"
        event_decision_map = {root_event.id: default_decision}

    decisions = list(event_decision_map.values())
    threat_event_ids = sorted(event_id for event_id, decision in event_decision_map.items() if decision == "threat")
    safe_event_ids = sorted(event_id for event_id, decision in event_decision_map.items() if decision in {"non-threat", "not-a-log"})
    mixed_decisions = bool(threat_event_ids and safe_event_ids)
    exact_pattern = (payload.exact_pattern or "").strip() or str(agent_analysis.get("exact_pattern") or "").strip() or None
    threat_types = _collect_feedback_threat_types(threat_type, agent_analysis.get("threat_types"), root_event, root_detection)
    attack_kinds = _normalize_text_list(agent_analysis.get("attack_kinds"), fallback=threat_types or ([threat_type] if threat_type else []))
    pattern_regexes = _pattern_regex_entries_from_feedback(
        agent_analysis=agent_analysis,
        exact_pattern=exact_pattern,
        threat_type=threat_type,
        threat_types=threat_types,
        attack_kinds=attack_kinds,
        analyst=payload.analyst or task.analyst,
        notes=payload.notes or task.notes,
        label=label,
    )
    threat_types = _resolve_taxonomy_types(
        session,
        threat_type=threat_type,
        threat_types=threat_types,
        attack_kinds=attack_kinds,
        regex_patterns=pattern_regexes,
        analyst=payload.analyst or task.analyst,
    )
    if threat_types:
        threat_type = threat_types[0]
    if not attack_kinds:
        attack_kinds = threat_types[:]
    for entry in pattern_regexes:
        entry["threat_type"] = threat_type or ""
        entry["threat_types"] = threat_types
        entry["attack_kind"] = attack_kinds[0] if attack_kinds else (threat_type or "")
        entry["attack_kinds"] = attack_kinds
    if mixed_decisions and not exact_pattern:
        raise HTTPException(status_code=400, detail="Mixed threat and non-threat selections require an exact threat pattern to refine pattern memory.")

    for event_id, decision in event_decision_map.items():
        event = EventStore(session).get(event_id)
        if not event:
            continue
        detection = DetectionStore(session).get(event.detection_id) if event.detection_id else None
        if decision in {"non-threat", "not-a-log"}:
            if detection:
                _suppress_event_detection(session, event, detection, payload.analyst or task.analyst, payload.notes or task.notes, task.id)
            event.analysis_state = decision
            event.review_task_id = None
            event.analysis_summary = payload.notes or task.notes or ("Marked as non-threat by analyst." if decision == "non-threat" else "Marked as not-a-log by analyst.")
            if not event.review_signature:
                event.review_signature = _review_signature_for_event(event)
            EventStore(session).update_event(event)
            _upsert_reviewed_event_memory(
                session,
                event,
                reviewed=True,
                analysis_state=decision,
                threat_type="",
                threat_types=[],
                severity=severity or "",
                explanation=event.analysis_summary,
                exact_pattern=exact_pattern or "",
                feedback_label=label,
                review_task_id=None,
            )
        elif decision == "threat":
            if detection:
                _confirm_detection(session, detection, payload.analyst or task.analyst, payload.notes or task.notes, task.id)
            else:
                _promote_event_to_detection(
                    session,
                    event,
                    threat_type or event.threat_type or "Insecure Input Validation",
                    severity or "High",
                    payload.analyst or task.analyst,
                    payload.notes or task.notes,
                    task.id,
                    threat_types=threat_types,
                )
            updated_event = EventStore(session).get(event.id)
            if updated_event:
                updated_event.analysis_state = "threat"
                updated_event.review_task_id = None
                if not updated_event.review_signature:
                    updated_event.review_signature = _review_signature_for_event(updated_event)
                EventStore(session).update_event(updated_event)
                _upsert_reviewed_event_memory(
                    session,
                    updated_event,
                    reviewed=True,
                    analysis_state="threat",
                    threat_type=threat_type or updated_event.threat_type or "",
                    threat_types=threat_types,
                    severity=severity or "",
                    explanation=payload.notes or task.notes or "Marked as threat by analyst.",
                    exact_pattern=exact_pattern or "",
                    feedback_label=label,
                    review_task_id=None,
                )

    final_label = "fp" if not threat_event_ids or mixed_decisions else ("fn" if label == "fn" else "tp")
    reviewed_records = _records_for_event_ids(session, sorted(event_decision_map.keys()))
    reviewed_threat_examples, reviewed_non_threat_examples = orchestrator.memory_agent.build_review_examples(
        reviewed_records,
        event_decision_map,
        threat_type,
        exact_pattern,
    )
    _apply_weight_learning(session, reviewed_records, event_decision_map)
    _update_safe_baselines(session, reviewed_records, event_decision_map)
    impacted_logs_payload = _build_impacted_log_payload(
        all_candidate_event_ids or candidate_event_ids or list(event_decision_map.keys()),
        event_decision_map,
        final_label,
        exact_pattern,
    )
    progress_payload = _progress_payload(
        task,
        all_candidate_event_ids or candidate_event_ids,
        event_decision_map,
        exact_pattern,
        len(impacted_logs_payload),
    )
    feedback = AnalystFeedbackRecordStore(session).add(
        AnalystFeedbackRecord(
            target_type="pattern" if task.task_type.startswith("pattern-") else "log",
            target_ref=task.template_hash,
            detection_id=root_detection.id if root_detection else None,
            event_id=root_event.id if root_event else None,
            template_hash=task.template_hash,
            label=final_label,
            threat_type=threat_type,
            severity=severity,
            analyst=payload.analyst or task.analyst,
            notes=payload.notes or task.notes,
            exact_pattern=exact_pattern,
            selected_event_ids_json=json.dumps(threat_event_ids),
            task_id=task.id,
            metadata_json=json.dumps(
                {
                    "task_type": task.task_type,
                    "title": task.title,
                    "root_event_id": root_event.id if root_event else None,
                    "root_detection_id": root_detection.id if root_detection else None,
                    "candidate_event_ids": all_candidate_event_ids or candidate_event_ids,
                    "progress": progress_payload,
                    "impacted_logs": impacted_logs_payload,
                    "memory_boundary": agent_analysis.get("separation_summary"),
                    "pattern_hint": payload.pattern_hint or task_payload.get("pattern_hint"),
                    "threat_types": threat_types,
                    "attack_kinds": attack_kinds,
                    "regex_patterns": pattern_regexes,
                    "validation_stats": agent_analysis.get("validation_stats") if isinstance(agent_analysis.get("validation_stats"), dict) else {},
                    "review_round": task_payload.get("review_round"),
                }
            ),
        )
    )

    PatternStore(session).set_analyst_override(
        template_hash=task.template_hash,
        label=final_label,
        threat_type=threat_type,
        analyst=feedback.analyst,
        notes=feedback.notes,
        severity=severity,
        exact_pattern=exact_pattern,
        selected_event_ids=threat_event_ids,
        task_id=task.id,
        feedback_id=feedback.id,
    )
    PatternStore(session).append_reviewed_examples(
        template_hash=task.template_hash,
        threat_type=threat_type,
        analyst=feedback.analyst,
        notes=feedback.notes,
        exact_pattern=exact_pattern,
        threat_examples=reviewed_threat_examples,
        non_threat_examples=reviewed_non_threat_examples,
        regex_patterns=pattern_regexes,
        attack_kinds=attack_kinds,
        threat_types=threat_types,
    )
    reviewed_memory = PatternStore(session).get_reviewed_examples(task.template_hash)
    safe_examples = [item for item in (reviewed_memory.get("non_threat_examples") or []) if isinstance(item, dict)]
    not_log_support = sum(1 for item in safe_examples if str(item.get("decision") or "") == "not-a-log")
    orchestrator.vector_store.update_metadata(
        task.template_hash,
        {
            "analyst_support": len(reviewed_memory.get("threat_examples") or []),
            "safe_support": len(safe_examples),
            "not_log_support": not_log_support,
            "decision": "analyst-refined",
            "threat_type": threat_type or "",
            "threat_types": threat_types,
            "exact_pattern": exact_pattern or "",
            "attack_kind": attack_kinds[0] if attack_kinds else "",
        },
    )

    task.status = "completed"
    task.analyst = feedback.analyst
    task.notes = feedback.notes
    task.result_json = json.dumps(
        {
            "feedback_id": feedback.id,
            "exact_pattern": exact_pattern,
            "selected_event_ids": threat_event_ids,
            "threat_type": threat_type,
            "threat_types": threat_types,
            "attack_kinds": attack_kinds,
            "regex_patterns": pattern_regexes,
            "validation_stats": agent_analysis.get("validation_stats") if isinstance(agent_analysis.get("validation_stats"), dict) else {},
            "progress": progress_payload,
            "impacted_logs": impacted_logs_payload,
            "event_decisions": [{"event_id": event_id, "decision": decision} for event_id, decision in sorted(event_decision_map.items())],
        }
    )
    task_store.update(task)

    _refresh_fewshot_memory(session)
    orchestrator.reload_vector_store()
    return _to_analyst_feedback_response(feedback, session)


def _resolve_agent_feedback_repair_task(task: AnalystAgentTask, payload: PatternFeedbackTaskResolvePayload, session):
    task_store = AnalystAgentTaskStore(session)
    feedback_store = AnalystFeedbackRecordStore(session)
    task_payload = _safe_json_object(task.payload_json)
    result = _safe_json_object(task.result_json)
    label = str(task_payload.get("label") or result.get("feedback_label") or "fp").strip().lower()
    if label not in {"fp", "fn", "tp"}:
        raise HTTPException(status_code=400, detail="Unsupported agent feedback repair label")
    feedback_id = _safe_int(task_payload.get("feedback_id"))
    feedback = feedback_store.get(feedback_id) if feedback_id else None
    if not feedback:
        raise HTTPException(status_code=404, detail="Feedback record not found for this repair task")

    root_event_id = _safe_int(task_payload.get("root_event_id") or task_payload.get("event_id") or feedback.event_id)
    root_detection_id = _safe_int(task_payload.get("root_detection_id") or feedback.detection_id)
    root_event = EventStore(session).get(root_event_id) if root_event_id else None
    root_detection = DetectionStore(session).get(root_detection_id) if root_detection_id else None
    if not root_event and feedback.event_id:
        root_event = EventStore(session).get(feedback.event_id)
    if not root_event:
        raise HTTPException(status_code=404, detail="Root event not found for this repair task")
    candidate_records = (
        _all_template_agent_records(session, root_event.template_hash, limit=5000)
        if root_event.template_hash
        else [_record_for_agent(root_event, root_detection)]
    )

    explicit_decisions = _explicit_event_decisions(payload)
    proposed_relabels = result.get("proposed_relabels") if isinstance(result.get("proposed_relabels"), list) else []
    event_decision_map: Dict[int, str] = dict(explicit_decisions)
    event_decision_map = _agent_repair_decision_map(
        result=result,
        candidate_records=candidate_records,
        label=label,
        root_event_id=int(root_event.id or 0),
        explicit_decisions=event_decision_map,
    )

    resolved_threat_type = str(
        payload.threat_type
        or result.get("threat_type")
        or feedback.threat_type
        or root_event.threat_type
        or (root_detection.threat_type if root_detection else "")
    ).strip()
    severity = str(
        result.get("severity")
        or feedback.severity
        or (root_detection.severity if root_detection else "")
        or "Medium"
    ).strip() or "Medium"
    threat_types = orchestrator._coerce_threat_types(result.get("threat_types"), resolved_threat_type)
    notes = payload.notes or feedback.notes or str(result.get("explanation") or "")
    actor = _repair_actor(task.analyst, feedback.analyst)

    if result.get("pattern_regex") and resolved_threat_type:
        orchestrator._persist_agent_rule_update(  # noqa: SLF001
            session=session,
            agent_result=result,
            normalized_fields=orchestrator.memory_agent.regex_only_event_view(root_event),
            rule_signal={"rule_hits": [task_payload.get("current_rule") or result.get("current_rule") or {}]},
            task_id=task.id,
            reason=f"feedback-{label}-resolved",
        )

    updated_rules = ThreatRuleStore(session).get_for_type(resolved_threat_type, enabled_only=False) if resolved_threat_type else []
    updated_rule_payload = _to_threat_rule_response(updated_rules[0]).model_dump(mode="json") if updated_rules else {}
    _apply_feedback_decision_map(
        session,
        event_decision_map=event_decision_map,
        threat_type=resolved_threat_type,
        severity=severity,
        notes=notes,
        task_id=int(task.id or 0),
        threat_types=threat_types,
        actor=actor,
        feedback_label=label,
    )

    candidate_event_ids = sorted({int(root_event.id or 0), *[event_id for event_id in event_decision_map.keys() if event_id]})
    impacted_logs_payload = _build_impacted_log_payload(
        candidate_event_ids,
        event_decision_map,
        label,
        str(result.get("pattern_regex") or ""),
    )
    reviewed_records = _records_for_event_ids(session, candidate_event_ids)
    reviewed_threat_examples, reviewed_non_threat_examples = orchestrator.memory_agent.build_review_examples(
        reviewed_records,
        event_decision_map,
        resolved_threat_type,
        str(result.get("pattern_regex") or ""),
    )
    completed_result = dict(result)
    completed_result["blocked_for_overlap_review"] = False
    completed_result["updated_rule"] = updated_rule_payload
    completed_result["progress"] = _completed_agent_repair_progress(
        label=label,
        result=completed_result,
        candidate_count=len(_decode_int_list(json.dumps(task_payload.get("all_candidate_event_ids") or candidate_event_ids))),
    )
    completed_result["impacted_logs"] = impacted_logs_payload
    completed_result["event_decisions"] = [
        {"event_id": event_id, "decision": decision}
        for event_id, decision in sorted(event_decision_map.items())
    ]

    feedback.task_id = task.id
    feedback.analyst = actor
    feedback.notes = notes
    feedback.threat_type = resolved_threat_type or feedback.threat_type
    feedback.severity = severity
    feedback.exact_pattern = str(result.get("pattern_regex") or feedback.exact_pattern or "")
    feedback.selected_event_ids_json = json.dumps([event_id for event_id, decision in sorted(event_decision_map.items()) if decision == "threat"])
    feedback.metadata_json = json.dumps(
        {
            "source": "agent-feedback-repair",
            "status": "catalog-updated",
            "memory_boundary": completed_result.get("explanation"),
            "regex_patterns": [
                {
                    "regex": str(completed_result.get("pattern_regex") or ""),
                    "target_field": str(completed_result.get("target_field") or completed_result.get("memory_target_field") or "URL"),
                    "old_regex": str((task_payload.get("current_rule") or {}).get("regex") or completed_result.get("old_regex") or ""),
                }
            ],
            "attack_kinds": [item for item in [completed_result.get("attack_kind"), resolved_threat_type] if item],
            "threat_types": threat_types,
            "validation_stats": completed_result.get("validation_stats") or {},
            "progress": completed_result.get("progress") or [],
            "impacted_logs": impacted_logs_payload,
            "old_rule": task_payload.get("current_rule") or completed_result.get("current_rule") or {},
            "updated_rule": updated_rule_payload,
            "blocked_for_overlap_review": False,
            "proposed_relabels": proposed_relabels,
            "overlap_rows": result.get("overlap_rows") or [],
        }
    )
    feedback_store.update(feedback)
    PatternStore(session).set_analyst_override(
        template_hash=root_event.template_hash,
        label=label,
        threat_type=resolved_threat_type,
        analyst=actor,
        notes=notes,
        severity=severity,
        exact_pattern=str(result.get("pattern_regex") or ""),
        selected_event_ids=[event_id for event_id, decision in sorted(event_decision_map.items()) if decision == "threat"],
        task_id=task.id,
        feedback_id=feedback.id,
    )
    PatternStore(session).append_reviewed_examples(
        template_hash=root_event.template_hash,
        threat_type=resolved_threat_type,
        analyst=actor,
        notes=notes,
        exact_pattern=str(result.get("pattern_regex") or ""),
        threat_examples=reviewed_threat_examples,
        non_threat_examples=reviewed_non_threat_examples,
        regex_patterns=[
            {
                "regex": str(completed_result.get("pattern_regex") or ""),
                "target_field": str(completed_result.get("target_field") or completed_result.get("memory_target_field") or "URL"),
                "decision": "threat" if label != "fp" else "non-threat",
                "threat_type": resolved_threat_type,
            }
        ],
        attack_kinds=[item for item in [completed_result.get("attack_kind"), resolved_threat_type] if item],
        threat_types=threat_types,
    )

    task.status = "completed"
    task.analyst = actor
    task.notes = notes
    task.threat_type = resolved_threat_type or task.threat_type
    task.result_json = json.dumps(completed_result)
    task_store.update(task)

    orchestrator.reload_vector_store()
    return _to_analyst_feedback_response(feedback, session)


def _progress_payload(task: AnalystAgentTask, candidate_event_ids: List[int], event_decision_map: Dict[int, str], exact_pattern: Optional[str], impacted_count: int) -> List[Dict[str, Any]]:
    threat_count = sum(1 for decision in event_decision_map.values() if decision == "threat")
    non_threat_count = sum(1 for decision in event_decision_map.values() if decision == "non-threat")
    not_log_count = sum(1 for decision in event_decision_map.values() if decision == "not-a-log")
    return [
        {
            "key": "memory-profile",
            "title": "Profile Memory Boundary",
            "status": "completed",
            "detail": f"Mapped feedback request to template {task.template_hash}.",
        },
        {
            "key": "similar-logs",
            "title": "Find Related Logs",
            "status": "completed",
            "detail": f"Collected {len(candidate_event_ids)} related logs for analyst review.",
        },
        {
            "key": "analyst-selection",
            "title": "Analyst Selection",
            "status": "completed",
            "detail": f"Analyst marked {threat_count} logs as threat, {non_threat_count} logs as non-threat, and {not_log_count} logs as not-a-log.",
        },
        {
            "key": "memory-update",
            "title": "Update Threat Memory",
            "status": "completed",
            "detail": "Pattern memory updated with analyst decision."
            + (f" Exact pattern: {exact_pattern}." if exact_pattern else ""),
        },
        {
            "key": "feedback-json",
            "title": "Sync Feedback JSON",
            "status": "completed",
            "detail": f"Updated feedback JSON and impacted log decisions for {impacted_count} logs.",
        },
    ]


def _task_progress(task: AnalystAgentTask, payload: Dict[str, Any], result: Dict[str, Any]) -> List[ProgressStepResponse]:
    progress_items = result.get("progress") or payload.get("progress")
    if not progress_items:
        candidate_count = len(payload.get("candidate_event_ids") or [])
        waiting = task.status != "completed"
        progress_items = [
            {
                "key": "memory-profile",
                "title": "Profile Memory Boundary",
                "status": "completed",
                "detail": f"Mapped review request to template {task.template_hash}.",
            },
            {
                "key": "similar-logs",
                "title": "Find Related Logs",
                "status": "completed",
                "detail": f"Collected {candidate_count} related logs for review.",
            },
            {
                "key": "analyst-selection",
                "title": "Analyst Selection",
                "status": "waiting" if waiting else "completed",
                "detail": "Waiting for analyst multi-select and exact-pattern guidance." if waiting else "Analyst selection completed.",
            },
            {
                "key": "memory-update",
                "title": "Update Threat Memory",
                "status": "pending" if waiting else "completed",
                "detail": "Agent will update pattern memory after analyst confirmation." if waiting else "Pattern memory updated.",
            },
            {
                "key": "feedback-json",
                "title": "Sync Feedback JSON",
                "status": "pending" if waiting else "completed",
                "detail": "Feedback JSON update pending analyst confirmation." if waiting else "Feedback JSON synced.",
            },
        ]
    return _deserialize_progress(progress_items)


def _completed_agent_repair_progress(label: str, result: Dict[str, Any], candidate_count: int) -> List[Dict[str, Any]]:
    regex_value = str(result.get("pattern_regex") or "")
    target_field = str(result.get("memory_target_field") or "URL")
    validation = result.get("validation_stats") if isinstance(result.get("validation_stats"), dict) else {}
    resolved_threat = str(result.get("threat_type") or "")
    action = "tightened" if label == "fp" else "expanded" if label == "fn" else "validated"
    review_status = result.get("review_status") if isinstance(result.get("review_status"), dict) else {}
    catalog_state = str(review_status.get("status") or "")
    if catalog_state == "catalog-updated":
        catalog_detail = f"Agent {action} the catalog rule for `{resolved_threat or 'unmapped-threat'}`."
    elif catalog_state == "catalog-unchanged-unclassified":
        catalog_detail = "Catalog unchanged because the agent could not determine a stable threat type for this correction."
    elif catalog_state.startswith("catalog-unchanged"):
        catalog_detail = "Catalog unchanged because the proposed URL regex could not be validated safely against historical verdicts."
    else:
        catalog_detail = f"Agent {action} the catalog rule for `{resolved_threat or 'unmapped-threat'}`."
    return [
        {
            "key": "load-candidates",
            "title": "Load Related Logs",
            "status": "completed",
            "detail": f"Loaded {candidate_count} nearby logs from the unified log embedding store.",
        },
        {
            "key": "derive-regex",
            "title": "Derive Regex Boundary",
            "status": "completed",
            "detail": f"Agent proposed `{regex_value}` on `{target_field}`.",
        },
        {
            "key": "validate-boundary",
            "title": "Validate Boundary",
            "status": "completed" if validation.get("validated") else "completed",
            "detail": (
                f"Threat matches: {validation.get('threat_matches', 0)}, "
                f"safe overlaps: {validation.get('safe_matches', 0)}, "
                f"precision: {validation.get('precision', 0.0)}."
            ),
        },
        {
            "key": "update-catalog",
            "title": "Update Threat Catalog",
            "status": "completed",
            "detail": catalog_detail,
        },
        {
            "key": "sync-feedback",
            "title": "Sync Feedback History",
            "status": "completed",
            "detail": "Stored the repair result, impacted logs, and validation outcome in analyst feedback history.",
        },
    ]


def _deserialize_progress(value: Any) -> List[ProgressStepResponse]:
    items = value if isinstance(value, list) else []
    output: List[ProgressStepResponse] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        output.append(
            ProgressStepResponse(
                key=str(item.get("key") or ""),
                title=str(item.get("title") or item.get("key") or "step"),
                status=str(item.get("status") or "pending"),
                detail=str(item.get("detail")) if item.get("detail") is not None else None,
            )
        )
    return output


def _build_agent_repair_impacted_logs(
    *,
    result: Dict[str, Any],
    candidate_records: List[Dict[str, Any]],
    label: str,
    root_event_id: int,
) -> List[Dict[str, Any]]:
    pattern = str(result.get("pattern_regex") or "").strip()
    target_field = str(result.get("memory_target_field") or "URL").strip() or "URL"
    impacted: List[Dict[str, Any]] = []
    for record in candidate_records:
        try:
            event_id = int(record.get("event_id") or 0)
        except Exception:
            continue
        if not event_id:
            continue
        normalized_log = record.get("normalized_log") if isinstance(record.get("normalized_log"), dict) else {}
        value = str(normalized_log.get(target_field) or "").strip()
        matched = False
        if pattern and value:
            try:
                matched = bool(re.search(pattern, value, re.IGNORECASE))
            except re.error:
                matched = pattern.lower() in value.lower()
        if event_id != root_event_id and not matched:
            continue
        if label == "fp":
            decision = "suppressed-root-log" if event_id == root_event_id else "validation-match-no-status-change"
            reason = (
                "Analyst feedback marked the triggering threat as a false positive and the agent tightened the regex boundary."
                if event_id == root_event_id
                else f"Matched the repaired exclusion boundary on {target_field}; kept unchanged until explicitly confirmed."
            )
        elif label == "fn":
            decision = "promoted-root-log" if event_id == root_event_id else "validation-match-no-status-change"
            reason = (
                "Analyst feedback marked the triggering log as a missed threat and the agent expanded the regex boundary."
                if event_id == root_event_id
                else f"Matched the expanded threat boundary on {target_field}; kept unchanged until explicitly confirmed."
            )
        else:
            decision = "confirmed-threat" if event_id == root_event_id else "validation-match-no-status-change"
            reason = "Validated against the repaired catalog rule without changing historical status."
        impacted.append({"event_id": event_id, "decision": decision, "reason": reason})
        if len(impacted) >= 24:
            break
    if not impacted and root_event_id:
        impacted.append(
            {
                "event_id": root_event_id,
                "decision": "updated-root-log",
                "reason": "The triggering log was used to repair the threat rule catalog.",
            }
    )
    return impacted


def _agent_repair_decision_map(
    *,
    result: Dict[str, Any],
    candidate_records: List[Dict[str, Any]],
    label: str,
    root_event_id: int,
    explicit_decisions: Optional[Dict[int, str]] = None,
) -> Dict[int, str]:
    output: Dict[int, str] = dict(explicit_decisions or {})
    if root_event_id:
        output.setdefault(root_event_id, "threat" if label != "fp" else "non-threat")
    return output


def _regex_matches(pattern: Optional[str], value: Optional[str]) -> bool:
    text = str(value or "").strip()
    regex_value = str(pattern or "").strip()
    if not text or not regex_value:
        return False
    try:
        return bool(re.search(regex_value, text, re.IGNORECASE))
    except re.error:
        return regex_value.lower() in text.lower()


def _repair_actor(*candidates: Optional[str]) -> str:
    return SYSTEM_AGENT_ACTOR


def _run_autonomous_feedback_repair(
    *,
    session,
    event_id: Optional[int],
    label: Optional[str],
    notes: Optional[str] = None,
    feedback_id: Optional[int] = None,
    detection_id: Optional[int] = None,
) -> tuple[AnalystFeedbackRecord, AnalystAgentTask]:
    actor = _repair_actor()
    normalized_label = str(label or "").strip().lower()
    if normalized_label not in {"fp", "fn"}:
        raise HTTPException(status_code=400, detail="Feedback label must be fp or fn")

    feedback_store = AnalystFeedbackRecordStore(session)
    event_store = EventStore(session)
    detection_store = DetectionStore(session)
    task_store = AnalystAgentTaskStore(session)
    rule_store = ThreatRuleStore(session)
    taxonomy_store = ThreatTaxonomyStore(session)

    feedback = feedback_store.get(feedback_id) if feedback_id else None
    event = event_store.get(feedback.event_id) if feedback and feedback.event_id else (event_store.get(event_id) if event_id else None)
    detection = (
        detection_store.get(feedback.detection_id)
        if feedback and feedback.detection_id
        else (detection_store.get(detection_id) if detection_id else None)
    )
    if detection and not event:
        event = event_store.get_by_detection(detection.id)
    if event and not detection and event.detection_id:
        detection = detection_store.get(event.detection_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found for feedback repair")
    if not event.template_hash:
        raise HTTPException(status_code=400, detail="Selected event has no template hash for autonomous repair")

    current_threat_type = str(
        (feedback.threat_type if feedback else None)
        or event.threat_type
        or (detection.threat_type if detection else "")
        or ""
    ).strip()

    if feedback is None:
        feedback = feedback_store.add(
            AnalystFeedbackRecord(
                status="completed",
                target_type="detection" if detection else "event",
                target_ref=str(detection.id if detection and detection.id is not None else event.id),
                detection_id=detection.id if detection and detection.id is not None else None,
                event_id=event.id,
                template_hash=event.template_hash,
                label=normalized_label,
                threat_type=current_threat_type or None,
                severity=detection.severity if detection else None,
                analyst=actor,
                notes=notes,
                metadata_json=json.dumps({"source": "autonomous-log-feedback"}),
            )
        )

    agent_records = _all_template_agent_records(session, event.template_hash)
    if not agent_records:
        agent_records = [_record_for_agent(event, detection)]

    current_rules = rule_store.get_for_type(current_threat_type, enabled_only=False) if current_threat_type else []
    current_rule_payloads = [_to_threat_rule_response(rule).model_dump(mode="json") for rule in current_rules]
    current_rule = current_rule_payloads[0] if current_rule_payloads else {}

    task = task_store.add(
        AnalystAgentTask(
            status="running",
            task_type=f"agent-feedback-repair-{normalized_label}",
            title=f"{normalized_label.upper()} autonomous catalog repair for event #{event.id}",
            prompt="The single agent is classifying the corrected log and autonomously repairing the URL regex catalog without manual review loops.",
            template_hash=event.template_hash,
            threat_type=current_threat_type or None,
            analyst=actor,
            notes=notes or feedback.notes,
            payload_json=json.dumps(
                {
                    "feedback_id": feedback.id,
                    "event_id": event.id,
                    "root_detection_id": detection.id if detection else None,
                    "label": normalized_label,
                    "current_rule": current_rule,
                    "candidate_event_ids": [item["event_id"] for item in agent_records if item.get("event_id")],
                }
            ),
        )
    )

    result = analyst_agent.repair_from_feedback(
        feedback_label=normalized_label,
        trigger_record=_record_for_agent(event, detection),
        candidate_records=agent_records,
        current_rules=current_rule_payloads,
        allowed_threat_types=taxonomy_store.list_names(),
    )

    resolved_threat_type = str(result.get("threat_type") or current_threat_type or "").strip()
    if resolved_threat_type:
        result["threat_type"] = resolved_threat_type
    result["threat_types"] = orchestrator._coerce_threat_types(result.get("threat_types"), resolved_threat_type)
    result["severity"] = str(result.get("severity") or (detection.severity if detection else None) or "Medium")
    result["old_rule"] = current_rule
    result["proposed_regex"] = str(result.get("pattern_regex") or "")
    result["target_field"] = "URL"
    result["overlap_rows"] = _agent_repair_overlap_rows(
        label=normalized_label,
        proposed_regex=result.get("proposed_regex"),
        target_field="URL",
        candidate_records=agent_records,
        root_event_id=int(event.id or 0),
    )
    result["blocked_for_overlap_review"] = False

    updated_rule_payload: Dict[str, Any] = {}
    catalog_status = "catalog-unchanged"
    validation_stats = result.get("validation_stats") if isinstance(result.get("validation_stats"), dict) else {}
    can_apply_root_feedback = True
    if normalized_label == "fn" and not resolved_threat_type:
        can_apply_root_feedback = False
        catalog_status = "catalog-unchanged-unclassified"
    elif result.get("proposed_regex") and resolved_threat_type and not result["overlap_rows"] and bool(validation_stats.get("validated")):
        catalog_change = orchestrator._persist_agent_rule_update(  # noqa: SLF001
            session=session,
            agent_result={**result, "memory_target_field": "URL"},
            normalized_fields=orchestrator.memory_agent.regex_only_event_view(event),
            rule_signal={"rule_hits": current_rule_payloads},
            task_id=task.id,
            reason=f"feedback-{normalized_label}",
        )
        updated_rule_payload = catalog_change.get("updated_rule") or {}
        catalog_status = "catalog-updated"
    else:
        AgentChangeLogStore(session).add(
            task_id=task.id,
            change_type="rule-repair-skipped",
            threat_type=resolved_threat_type or current_threat_type or None,
            rule_id=current_rule.get("id"),
            old_regex=str(current_rule.get("regex") or ""),
            new_regex=str(result.get("proposed_regex") or ""),
            summary={
                "label": normalized_label,
                "validation_stats": validation_stats,
                "overlap_rows": result["overlap_rows"],
                "reason": "Catalog unchanged because the proposed URL regex could not be validated without affecting prior labeled history.",
            },
            status="completed",
        )
        if result["overlap_rows"]:
            catalog_status = "catalog-unchanged-history-conflict"
        elif not result.get("proposed_regex"):
            catalog_status = "catalog-unchanged-no-regex"
        else:
            catalog_status = "catalog-unchanged-validation-failed"

    event_decision_map = {int(event.id): ("non-threat" if normalized_label == "fp" else "threat")} if event.id is not None else {}
    if can_apply_root_feedback:
        _apply_feedback_decision_map(
            session,
            event_decision_map=event_decision_map,
            threat_type=resolved_threat_type,
            severity=result["severity"],
            notes=notes or str(result.get("explanation") or ""),
            task_id=task.id,
            threat_types=result.get("threat_types") or ([resolved_threat_type] if resolved_threat_type else []),
            actor=actor,
            feedback_label=normalized_label,
        )
    else:
        event_decision_map = {}

    if can_apply_root_feedback:
        impacted_logs = _build_agent_repair_impacted_logs(
            result={**result, "memory_target_field": "URL"},
            candidate_records=agent_records,
            label=normalized_label,
            root_event_id=event.id or 0,
        )
    else:
        impacted_logs = [
            {
                "event_id": int(event.id or 0),
                "decision": "feedback-recorded-no-status-change",
                "reason": "The agent recorded the correction attempt but left the stored verdict unchanged because it could not derive a safe threat type or regex boundary.",
            }
        ]
    result["impacted_logs"] = impacted_logs
    result["updated_rule"] = updated_rule_payload
    result["review_status"] = {
        "status": catalog_status,
        "overlap_count": len(result["overlap_rows"]),
        "catalog_updated": bool(updated_rule_payload),
    }
    result["progress"] = _completed_agent_repair_progress(
        label=normalized_label,
        result={**result, "memory_target_field": "URL"},
        candidate_count=len(agent_records),
    )

    feedback.status = "completed"
    feedback.task_id = task.id
    feedback.analyst = actor
    feedback.threat_type = resolved_threat_type or feedback.threat_type
    feedback.severity = result["severity"]
    feedback.exact_pattern = str(result.get("proposed_regex") or "")
    feedback.notes = notes or feedback.notes or str(result.get("explanation") or "")
    feedback.selected_event_ids_json = json.dumps([int(event.id)]) if can_apply_root_feedback and normalized_label == "fn" and event.id is not None else json.dumps([])
    feedback.metadata_json = json.dumps(
        {
            "source": "autonomous-log-feedback",
            "old_rule": current_rule,
            "updated_rule": updated_rule_payload,
            "validation_stats": validation_stats,
            "progress": result.get("progress") or [],
            "impacted_logs": impacted_logs,
            "overlap_rows": result["overlap_rows"],
            "blocked_for_overlap_review": False,
            "review_status": result["review_status"],
            "regex_patterns": [
                {
                    "regex": str(result.get("proposed_regex") or ""),
                    "target_field": "URL",
                    "old_regex": str(current_rule.get("regex") or ""),
                }
            ],
            "agent_iterations": result.get("iterations") or result.get("agent_iterations") or [],
            "catalog_change_applied": bool(updated_rule_payload),
            "root_feedback_applied": can_apply_root_feedback,
        }
    )
    feedback_store.update(feedback)

    task.status = "completed"
    task.threat_type = resolved_threat_type or task.threat_type
    task.notes = feedback.notes
    task.result_json = json.dumps(result)
    task_store.update(task)
    orchestrator.reload_vector_store()
    return feedback, task


def _agent_repair_overlap_rows(
    *,
    label: str,
    proposed_regex: Optional[str],
    target_field: Optional[str],
    candidate_records: List[Dict[str, Any]],
    root_event_id: int,
) -> List[Dict[str, Any]]:
    field_name = str(target_field or "URL").strip() or "URL"
    overlap_rows: List[Dict[str, Any]] = []
    for record in candidate_records:
        try:
            event_id = int(record.get("event_id") or 0)
        except Exception:
            continue
        if not event_id or event_id == root_event_id:
            continue
        normalized_log = record.get("normalized_log") if isinstance(record.get("normalized_log"), dict) else {}
        field_value = str(normalized_log.get(field_name) or "-").strip() or "-"
        current_state = str(record.get("analysis_state") or "non-threat").strip().lower()
        matched = _regex_matches(proposed_regex, field_value)
        if label == "fn":
            if not matched or current_state not in {"non-threat", "not-a-log"}:
                continue
            overlap_rows.append(
                {
                    "event_id": event_id,
                    "current_state": current_state,
                    "proposed_state": "threat",
                    "target_field": field_name,
                    "target_field_value": field_value,
                    "matched": True,
                    "reason": f"The expanded regex also matches a previously {current_state} log on {field_name}.",
                }
            )
        elif label == "fp":
            if current_state != "threat" or matched:
                continue
            overlap_rows.append(
                {
                    "event_id": event_id,
                    "current_state": current_state,
                    "proposed_state": "non-threat",
                    "target_field": field_name,
                    "target_field_value": field_value,
                    "matched": False,
                    "reason": f"The narrowed regex would exclude this previously-threat log on {field_name}.",
                }
            )
    return overlap_rows[:200]


def _proposed_relabels_from_overlap(overlap_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output: List[Dict[str, Any]] = []
    for item in overlap_rows:
        event_id = _safe_int(item.get("event_id"))
        proposed_state = str(item.get("proposed_state") or "").strip().lower()
        if not event_id or proposed_state not in {"threat", "non-threat", "not-a-log"}:
            continue
        output.append(
            {
                "event_id": event_id,
                "decision": proposed_state,
                "reason": str(item.get("reason") or ""),
                "target_field": str(item.get("target_field") or "URL"),
                "target_field_value": str(item.get("target_field_value") or "-"),
            }
        )
    return output


def _blocked_agent_repair_progress(
    *,
    label: str,
    result: Dict[str, Any],
    candidate_count: int,
    overlap_count: int,
) -> List[Dict[str, Any]]:
    regex_value = str(result.get("pattern_regex") or "")
    target_field = str(result.get("memory_target_field") or "URL")
    validation = result.get("validation_stats") if isinstance(result.get("validation_stats"), dict) else {}
    return [
        {
            "key": "load-candidates",
            "title": "Load Related Logs",
            "status": "completed",
            "detail": f"Loaded {candidate_count} nearby logs from the unified log embedding store.",
        },
        {
            "key": "derive-regex",
            "title": "Agent Proposes Regex",
            "status": "completed",
            "detail": f"Agent proposed `{regex_value}` on `{target_field}` for the {label.upper()} repair.",
        },
        {
            "key": "validate-boundary",
            "title": "Validate Boundary",
            "status": "completed",
            "detail": (
                f"Threat matches: {validation.get('threat_matches', 0)}, "
                f"safe overlaps: {validation.get('safe_matches', 0)}, "
                f"precision: {validation.get('precision', 0.0)}."
            ),
        },
        {
            "key": "overlap-review",
            "title": "Waiting For Overlap Review",
            "status": "waiting",
            "detail": f"Found {overlap_count} conflicting historical logs. Analyst confirmation is required before updating the catalog.",
        },
        {
            "key": "update-catalog",
            "title": "Update Threat Catalog",
            "status": "pending",
            "detail": "The catalog update is blocked until the overlap review is resolved.",
        },
    ]


def _all_template_agent_records(session, template_hash: str, limit: int = 5000) -> List[Dict[str, Any]]:
    records = EventStore(session).list_records_for_template(template_hash, limit=limit)
    return [_record_for_agent(item["event"], item.get("detection")) for item in records]


def _default_root_decision(label: str) -> str:
    return "non-threat" if label == "fp" else "threat"


def _apply_feedback_decision_map(
    session,
    *,
    event_decision_map: Dict[int, str],
    threat_type: Optional[str],
    severity: str,
    notes: Optional[str],
    task_id: int,
    threat_types: Optional[List[str]] = None,
    actor: str = SYSTEM_AGENT_ACTOR,
    feedback_label: Optional[str] = None,
) -> None:
    event_store = EventStore(session)
    detection_store = DetectionStore(session)
    resolved_threat_types = threat_types or ([threat_type] if threat_type else [])
    for event_id, decision in sorted(event_decision_map.items()):
        event = event_store.get(event_id)
        if not event:
            continue
        detection = detection_store.get(event.detection_id) if event.detection_id else None
        if decision in {"non-threat", "not-a-log"}:
            if detection:
                _suppress_event_detection(session, event, detection, actor, notes, task_id)
            event.analysis_state = decision
            event.review_task_id = None
            event.analysis_summary = notes or ("Marked as non-threat by the repair workflow." if decision == "non-threat" else "Marked as not-a-log by the repair workflow.")
            if not event.review_signature:
                event.review_signature = _review_signature_for_event(event)
            event_store.update_event(event)
            _upsert_reviewed_event_memory(
                session,
                event,
                reviewed=True,
                analysis_state=decision,
                threat_type="",
                threat_types=[],
                severity=severity,
                explanation=event.analysis_summary,
                feedback_label=feedback_label or ("fp" if decision == "non-threat" else "not-a-log"),
                review_task_id=None,
            )
            continue
        if decision != "threat":
            continue
        if detection:
            _confirm_detection(session, detection, actor, notes, task_id)
        else:
            detection = _promote_event_to_detection(
                session,
                event,
                threat_type or event.threat_type or "Insecure Input Validation",
                severity,
                actor,
                notes or "Promoted by the repair workflow.",
                task_id,
                threat_types=resolved_threat_types,
            )
        updated_event = event_store.get(event.id)
        if updated_event:
            updated_event.analysis_state = "threat"
            updated_event.review_task_id = None
            if not updated_event.review_signature:
                updated_event.review_signature = _review_signature_for_event(updated_event)
            event_store.update_event(updated_event)
            _upsert_reviewed_event_memory(
                session,
                updated_event,
                reviewed=True,
                analysis_state="threat",
                threat_type=threat_type or updated_event.threat_type or "",
                threat_types=resolved_threat_types,
                severity=severity,
                explanation=notes or "Marked as threat by the repair workflow.",
                feedback_label=feedback_label or "fn",
                review_task_id=None,
            )


def _build_impacted_log_payload(candidate_event_ids: List[int], event_decision_map: Dict[int, str], label: str, exact_pattern: Optional[str]) -> List[Dict[str, Any]]:
    impacted: List[Dict[str, Any]] = []
    for event_id in candidate_event_ids:
        analyst_decision = event_decision_map.get(event_id)
        if analyst_decision == "threat":
            decision = "promoted-threat" if label == "fn" else "kept-threat"
            reason = "Marked as threat by analyst during agent review."
        elif analyst_decision == "not-a-log":
            decision = "excluded-not-a-log"
            reason = "Marked as not-a-log by analyst and excluded from threat memory."
        elif analyst_decision == "non-threat":
            if label == "fn":
                decision = "remains-clean"
                reason = "Marked as non-threat by analyst."
            else:
                decision = "suppressed-unless-exact-pattern" if exact_pattern else "suppressed"
                reason = (
                    f"Marked as non-threat; future matches require exact pattern {exact_pattern}."
                    if exact_pattern
                    else "Marked as non-threat by analyst."
                )
        else:
            decision = "needs-followup"
            reason = "No explicit analyst decision was recorded for this related log."
        impacted.append({"event_id": event_id, "decision": decision, "reason": reason})
    return impacted


def _event_decision_map(payload: PatternFeedbackTaskResolvePayload, task_payload: Dict[str, Any]) -> Dict[int, str]:
    output: Dict[int, str] = {}
    for item in payload.event_decisions:
        decision = str(item.decision or "").strip().lower()
        if decision not in {"threat", "non-threat", "not-a-log"}:
            continue
        output[int(item.event_id)] = decision
    if output:
        return output
    for event_id in payload.selected_event_ids:
        output[int(event_id)] = "threat"
    if output:
        return output
    analysis = task_payload.get("analysis")
    suggestions = analysis.get("suggested_event_decisions") if isinstance(analysis, dict) else []
    for item in suggestions or []:
        if not isinstance(item, dict):
            continue
        try:
            event_id = int(item.get("event_id"))
        except Exception:
            continue
        decision = str(item.get("decision") or "").strip().lower()
        if decision in {"threat", "non-threat", "not-a-log"}:
            output[event_id] = decision
    return output


def _explicit_event_decisions(payload: PatternFeedbackTaskResolvePayload) -> Dict[int, str]:
    output: Dict[int, str] = {}
    for item in payload.event_decisions:
        try:
            event_id = int(item.event_id)
        except Exception:
            continue
        decision = str(item.decision or "").strip().lower()
        if decision not in {"threat", "non-threat", "not-a-log", "needs-analyst-review"}:
            continue
        output[event_id] = decision
    for event_id in payload.selected_event_ids:
        try:
            output[int(event_id)] = "threat"
        except Exception:
            continue
    return output


def _load_decision_history(value: Any) -> Dict[int, str]:
    parsed = value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except Exception:
            parsed = {}
    output: Dict[int, str] = {}
    if isinstance(parsed, dict):
        iterable = parsed.items()
    elif isinstance(parsed, list):
        iterable = [
            (item.get("event_id"), item.get("decision"))
            for item in parsed
            if isinstance(item, dict)
        ]
    else:
        iterable = []
    for raw_event_id, raw_decision in iterable:
        try:
            event_id = int(raw_event_id)
        except Exception:
            continue
        decision = str(raw_decision or "").strip().lower()
        if decision not in {"threat", "non-threat", "not-a-log", "needs-analyst-review"}:
            continue
        output[event_id] = decision
    return output


def _candidate_batch(
    all_candidate_event_ids: List[int],
    decision_history: Dict[int, str],
    *,
    focus_event_ids: Optional[List[int]] = None,
    limit: int = ANALYST_REVIEW_BATCH_SIZE,
    root_event_id: Optional[int] = None,
) -> List[int]:
    final_decisions = {"threat", "non-threat", "not-a-log"}
    ordered_all: List[int] = []
    seen = set()
    for raw_event_id in all_candidate_event_ids or []:
        try:
            event_id = int(raw_event_id)
        except Exception:
            continue
        if event_id <= 0 or event_id in seen:
            continue
        seen.add(event_id)
        ordered_all.append(event_id)

    def is_unresolved(event_id: int) -> bool:
        return str(decision_history.get(event_id) or "").strip().lower() not in final_decisions

    batch: List[int] = []
    added = set()

    def add(event_id: Optional[int], *, unresolved_only: bool = False):
        if not event_id:
            return
        event_id = int(event_id)
        if event_id in added or event_id not in seen:
            return
        if unresolved_only and not is_unresolved(event_id):
            return
        added.add(event_id)
        batch.append(event_id)

    add(root_event_id, unresolved_only=False)
    for event_id in focus_event_ids or []:
        add(event_id, unresolved_only=True)
    for event_id in ordered_all:
        add(event_id, unresolved_only=True)
        if len(batch) >= limit:
            return batch[:limit]
    if not batch:
        add(root_event_id, unresolved_only=False)
    if not batch:
        for event_id in ordered_all:
            add(event_id, unresolved_only=False)
            if len(batch) >= limit:
                break
    return batch[:limit]


def _merge_agent_analysis(existing: Any, refined: Any) -> Dict[str, Any]:
    merged = dict(existing) if isinstance(existing, dict) else {}
    if not isinstance(refined, dict):
        return merged
    for key, value in refined.items():
        if value is None:
            continue
        if isinstance(value, str) and not value.strip() and merged.get(key):
            continue
        if isinstance(value, (list, dict)) and not value and merged.get(key):
            continue
        merged[key] = value
    return merged


def _normalize_text_list(value: Any, fallback: Optional[List[str]] = None, limit: int = 8) -> List[str]:
    output: List[str] = []
    seen = set()
    for collection in (value or [], fallback or []):
        iterable = collection if isinstance(collection, list) else [collection]
        for item in iterable:
            text = str(item or "").strip()
            if not text or text in seen:
                continue
            seen.add(text)
            output.append(text)
    return output[:limit]


def _pattern_regex_entries_from_feedback(
    *,
    agent_analysis: Dict[str, Any],
    exact_pattern: Optional[str],
    threat_type: Optional[str],
    threat_types: List[str],
    attack_kinds: List[str],
    analyst: Optional[str],
    notes: Optional[str],
    label: str,
) -> List[Dict[str, Any]]:
    if label == "fp" and not exact_pattern:
        return []
    pattern_regex = str(agent_analysis.get("pattern_regex") or "").strip()
    if not pattern_regex and exact_pattern:
        pattern_regex = str(exact_pattern).strip()
    if not pattern_regex:
        return []
    memory_target_field = str(agent_analysis.get("memory_target_field") or "URL").strip() or "URL"
    validation_stats = agent_analysis.get("validation_stats") if isinstance(agent_analysis.get("validation_stats"), dict) else {}
    return [
        {
            "regex": pattern_regex,
            "target_field": memory_target_field,
            "decision": "threat" if label != "fp" or exact_pattern else "threat",
            "threat_type": threat_type or (threat_types[0] if threat_types else ""),
            "threat_types": threat_types,
            "attack_kind": attack_kinds[0] if attack_kinds else (threat_type or ""),
            "attack_kinds": attack_kinds,
            "reason": str(agent_analysis.get("differentiator") or agent_analysis.get("separation_summary") or notes or "Analyst-confirmed regex boundary."),
            "analyst": analyst,
            "match_count": int(validation_stats.get("threat_matches") or 0),
            "false_match_count": int(validation_stats.get("safe_matches") or 0),
            "last_validated_at": datetime.utcnow().isoformat(),
            "updated_at": datetime.utcnow().isoformat(),
        }
    ]


def _iterative_task_progress(
    task: AnalystAgentTask,
    *,
    candidate_total: int,
    decision_history: Dict[int, str],
    next_candidate_ids: List[int],
    refined: Dict[str, Any],
    review_round: int,
    max_rounds: int,
) -> List[Dict[str, Any]]:
    threat_count = sum(1 for decision in decision_history.values() if decision == "threat")
    non_threat_count = sum(1 for decision in decision_history.values() if decision == "non-threat")
    not_log_count = sum(1 for decision in decision_history.values() if decision == "not-a-log")
    follow_up = str(refined.get("follow_up_question") or refined.get("ambiguity_reason") or "The agent prepared the next focused set for analyst confirmation.")
    analyst_status = "waiting" if next_candidate_ids else "ready"
    analyst_detail = (
        f"{follow_up} Current batch size: {len(next_candidate_ids)}."
        if next_candidate_ids
        else "The current analyst decisions are enough to finalize the memory boundary."
    )
    if review_round >= max_rounds and next_candidate_ids:
        analyst_status = "ready"
        analyst_detail = (
            f"Reached review round {review_round} of {max_rounds}. "
            "Use the current regex candidate and the labeled logs to resolve the task."
        )
    return [
        {
            "key": "pattern-profile",
            "title": "Profile Threat Pattern",
            "status": "completed",
            "detail": str(refined.get("summary") or f"Reviewed template {task.template_hash}."),
        },
        {
            "key": "related-logs",
            "title": "Find Similar Logs",
            "status": "completed",
            "detail": f"Tracking {candidate_total} related logs and focusing the next review batch to {len(next_candidate_ids)} logs.",
        },
        {
            "key": "analyst-selection",
            "title": "Ask Analyst For Log Decisions",
            "status": analyst_status,
            "detail": f"{analyst_detail} Round {review_round}/{max_rounds}. Decisions so far: threat {threat_count}, non-threat {non_threat_count}, not-a-log {not_log_count}.",
        },
        {
            "key": "pattern-memory",
            "title": "Update Pattern Memory",
            "status": "pending",
            "detail": "Pattern memory will be updated after the analyst resolves the refined review set.",
        },
        {
            "key": "feedback-json",
            "title": "Sync Feedback JSON",
            "status": "pending",
            "detail": "Feedback JSON will be rewritten after the analyst finalizes the review.",
        },
    ]


def _collect_feedback_threat_types(
    threat_type: Optional[str],
    extra_types: Any,
    root_event: Optional[Event],
    root_detection: Optional[Detection],
) -> List[str]:
    event_trace = _safe_json_object(root_event.decision_trace) if root_event and root_event.decision_trace else {}
    detection_trace = _safe_json_object(root_detection.decision_trace) if root_detection and root_detection.decision_trace else {}
    return orchestrator._merge_threat_types(
        threat_type,
        extra_types if isinstance(extra_types, list) else orchestrator._coerce_threat_types(extra_types),
        event_trace.get("threat_types"),
        detection_trace.get("threat_types"),
    )


def _resolve_taxonomy_types(
    session,
    *,
    threat_type: Optional[str],
    threat_types: List[str],
    attack_kinds: List[str],
    regex_patterns: List[Dict[str, Any]],
    analyst: Optional[str],
) -> List[str]:
    taxonomy_store = ThreatTaxonomyStore(session)
    resolved: List[str] = []
    seen = set()
    merged = orchestrator._merge_threat_types(threat_type, threat_types)
    for index, value in enumerate(merged):
        existing = taxonomy_store.get_by_name(value)
        record = taxonomy_store.resolve_or_create(
            value,
            attack_kind_summary=(attack_kinds[index] if index < len(attack_kinds) else attack_kinds[0] if attack_kinds else value),
            metadata={
                "analyst": analyst,
                "regex_patterns": regex_patterns,
                "auto_added": existing is None,
            },
        )
        canonical = str(record.canonical_name if record else value).strip()
        if canonical and canonical not in seen:
            seen.add(canonical)
            resolved.append(canonical)
    return resolved


def _apply_weight_learning(session, reviewed_records: List[Dict[str, Any]], event_decision_map: Dict[int, str]) -> None:
    weight_store = FieldWeightStore(session)
    profile = weight_store.load_profile(orchestrator.similarity_engine.field_names)
    updated = profile
    for item in reviewed_records:
        event = item.get("event")
        if not isinstance(event, Event) or event.id is None:
            continue
        confirmed_decision = str(event_decision_map.get(event.id) or "").strip().lower()
        if confirmed_decision not in {"threat", "non-threat"}:
            continue
        detection = item.get("detection")
        decision_trace = _safe_json_object(detection.decision_trace if detection and detection.decision_trace else event.decision_trace)
        score_breakdown = decision_trace.get("score_breakdown") if isinstance(decision_trace.get("score_breakdown"), dict) else {}
        if not score_breakdown:
            continue
        updated = orchestrator.similarity_engine.update_weight_profile(
            current_profile=updated,
            score_breakdown=score_breakdown,
            confirmed_decision=confirmed_decision,
        )
    weight_store.save_profile(
        field_names=orchestrator.similarity_engine.field_names,
        threat_weights=updated.get("threat_weights") or profile.get("threat_weights") or {},
        safe_weights=updated.get("safe_weights") or profile.get("safe_weights") or {},
        multipliers=updated.get("multipliers") or profile.get("multipliers") or {},
        training_counts=updated.get("training_counts") or profile.get("training_counts") or {},
    )


def _update_safe_baselines(session, reviewed_records: List[Dict[str, Any]], event_decision_map: Dict[int, str]) -> None:
    baseline_store = BaselineProfileStore(session)
    for item in reviewed_records:
        event = item.get("event")
        if not isinstance(event, Event) or event.id is None:
            continue
        if str(event_decision_map.get(event.id) or "").strip().lower() != "non-threat":
            continue
        normalized_payload = orchestrator.memory_agent.regex_only_event_view(event)
        if "LogKind" in normalized_payload:
            continue
        scope_key = orchestrator.similarity_engine.baseline_scope_key(
            NormalizedLog(
                raw_text=_extract_raw_log(event.raw_payload) or "",
                timestamp=event.event_timestamp or event.created_at.isoformat(),
                source_ip=event.source_ip or "",
                endpoint=event.url or "",
                method=event.method or "",
                query_string=event.query or "",
                payload="",
                status_code=int(event.status or 0),
                user_agent=event.user_agent or "",
                service_name=event.service_name or "",
                headers={},
                metadata={},
            ),
            normalized_payload,
        )
        current = baseline_store.load_stats(scope_key)
        updated = orchestrator.similarity_engine.update_baseline_stats(current.get("stats") or {}, normalized_payload)
        baseline_store.save_stats(
            scope_key=scope_key,
            service_name=event.service_name,
            host_name=str(normalized_payload.get("HostName") or "-"),
            daemon=str(normalized_payload.get("Daemon") or "-"),
            sample_count=max(int(current.get("sample_count") or 0) + 1, 1),
            stats=updated,
        )


def _record_for_agent(event: Event, detection: Optional[Detection]) -> Dict[str, Any]:
    decision_trace = _safe_json_object(detection.decision_trace if detection and detection.decision_trace else event.decision_trace)
    return {
        "event_id": event.id,
        "detection_id": event.detection_id,
        "is_threat": bool(event.is_threat),
        "analysis_state": event.analysis_state,
        "threat_type": event.threat_type or (detection.threat_type if detection else None),
        "threat_types": orchestrator._coerce_threat_types(
            decision_trace.get("threat_types"),
            event.threat_type or (detection.threat_type if detection else None),
        ),
        "severity": detection.severity if detection else None,
        "confidence": float(detection.confidence or 0.0) if detection and detection.confidence is not None else 0.0,
        "source_file": event.source_file,
        "run_id": event.run_id,
        "line_number": event.line_number,
        "method": event.method,
        "endpoint": event.url,
        "status_code": event.status,
        "template_hash": event.template_hash,
        "review_signature": event.review_signature or _review_signature_for_event(event),
        "raw_log": _extract_raw_log(detection.raw_payload if detection and detection.raw_payload else event.raw_payload),
        "normalized_log": orchestrator.memory_agent.regex_only_event_view(event),
        "rule_hits": decision_trace.get("rule_hits") if isinstance(decision_trace.get("rule_hits"), list) else [],
        "field_contributions": decision_trace.get("field_contributions") if isinstance(decision_trace.get("field_contributions"), dict) else {},
        "gate_results": decision_trace.get("gate_results") if isinstance(decision_trace.get("gate_results"), dict) else {},
        "suppressor_results": decision_trace.get("suppressor_results") if isinstance(decision_trace.get("suppressor_results"), dict) else {},
        "neighbor_matches": decision_trace.get("neighbor_matches") if isinstance(decision_trace.get("neighbor_matches"), list) else [],
        "review_status": decision_trace.get("review_status") if isinstance(decision_trace.get("review_status"), dict) else {},
    }


def _event_embedding_like_payload(event: Event) -> Dict[str, Any]:
    return orchestrator.memory_agent.build_event_view(event)


def _missing_fields_from_payload(normalized_payload: Dict[str, Any]) -> List[str]:
    if "LogKind" in normalized_payload:
        return ["structured_regex_match"]
    regex_fields = (
        "HostName",
        "Daemon",
        "DstIP",
        "SrcIP",
        "UserID",
        "domain",
        "SystemTStamp",
        "HTTPMethod",
        "URL",
        "responsecode",
        "RXLen",
        "TimeTaken",
        "HTTPReferer",
        "UserAgent",
    )
    if any(key in normalized_payload for key in regex_fields):
        return [key for key in regex_fields if str(normalized_payload.get(key) or "").strip() in {"", "-"}]
    missing: List[str] = []
    for key in ("query_string", "payload", "user_agent", "request_line"):
        if not str(normalized_payload.get(key) or "").strip():
            missing.append(key)
    decoded = normalized_payload.get("metadata", {}).get("decoded", {}) if isinstance(normalized_payload.get("metadata"), dict) else {}
    for key in ("domain", "referer", "user_id", "duration", "destination_ip"):
        if not str(decoded.get(key) or "").strip():
            missing.append(key)
    return sorted(missing)


def _review_examples_for_events(
    session,
    event_ids: List[int],
    decision: str,
    threat_type: Optional[str],
    exact_pattern: Optional[str],
) -> List[Dict[str, Any]]:
    examples: List[Dict[str, Any]] = []
    for item in _records_for_event_ids(session, event_ids):
        event = item["event"]
        detection = item.get("detection")
        normalized_payload = _event_embedding_like_payload(event)
        decision_trace = _safe_json_object(detection.decision_trace if detection and detection.decision_trace else event.decision_trace)
        examples.append(
            {
                "event_id": event.id,
                "detection_id": detection.id if detection else None,
                "decision": decision,
                "threat_type": threat_type or event.threat_type or (detection.threat_type if detection else None),
                "exact_pattern": exact_pattern,
                "normalized_log": normalized_payload,
                "score_breakdown": decision_trace.get("score_breakdown") if isinstance(decision_trace.get("score_breakdown"), dict) else {},
                "regex_matches": decision_trace.get("regex_matches") if isinstance(decision_trace.get("regex_matches"), list) else [],
                "missing_fields": _missing_fields_from_payload(normalized_payload),
                "reviewed_at": datetime.utcnow().isoformat(),
            }
        )
    return examples


def _initial_task_progress(agent_analysis: Dict[str, Any], candidate_count: int) -> List[Dict[str, Any]]:
    ambiguity = bool(agent_analysis.get("ambiguity"))
    return [
        {
            "key": "pattern-profile",
            "title": "Profile Threat Pattern",
            "status": "completed",
            "detail": str(agent_analysis.get("summary") or "Pattern summary prepared."),
        },
        {
            "key": "related-logs",
            "title": "Find Similar Logs",
            "status": "completed",
            "detail": f"Collected {candidate_count} similar logs for analyst review.",
        },
        {
            "key": "analyst-selection",
            "title": "Ask Analyst For Log Decisions",
            "status": "waiting" if ambiguity else "ready",
            "detail": str(agent_analysis.get("ambiguity_reason") or "Suggested decisions are ready for analyst confirmation."),
        },
        {
            "key": "pattern-memory",
            "title": "Update Pattern Memory",
            "status": "pending",
            "detail": "Pattern memory update will run after analyst confirms the related logs.",
        },
        {
            "key": "feedback-json",
            "title": "Sync Feedback JSON",
            "status": "pending",
            "detail": "Feedback JSON will be rewritten after the analyst review is resolved.",
        },
    ]


def _deserialize_impacted_logs(value: Any, session) -> List[ImpactedLogResponse]:
    if not isinstance(value, list):
        return []
    event_ids = []
    for item in value:
        if isinstance(item, dict) and item.get("event_id") is not None:
            try:
                event_ids.append(int(item.get("event_id")))
            except Exception:
                continue
    records = {item["event"].id: item for item in _records_for_event_ids(session, event_ids)} if session and event_ids else {}
    output: List[ImpactedLogResponse] = []
    for item in value:
        if not isinstance(item, dict) or item.get("event_id") is None:
            continue
        event_id = int(item.get("event_id"))
        record_item = records.get(event_id)
        output.append(
            ImpactedLogResponse(
                event_id=event_id,
                detection_id=record_item["detection"].id if record_item and record_item.get("detection") else None,
                decision=str(item.get("decision") or ""),
                reason=str(item.get("reason")) if item.get("reason") is not None else None,
                record=_to_record_response(record_item["event"], record_item.get("detection"), record_item.get("feedback"), record_item.get("analyst_feedback")) if record_item else None,
            )
        )
    return output


def _records_for_event_ids(session, event_ids: List[int]) -> List[Dict[str, Any]]:
    records = EventStore(session).list_records_for_event_ids(event_ids)
    events = [item["event"] for item in records]
    detections = {
        item["detection"].id: item["detection"]
        for item in records
        if item.get("detection") and item["detection"].id is not None
    }
    analyst_map = _latest_analyst_feedback_map(session, events, detections)
    for item in records:
        item["analyst_feedback"] = analyst_map.get(item["event"].id)
    return records


def _latest_analyst_feedback_map(session, events: List[Event], detections: Dict[int, Detection]) -> Dict[int, AnalystFeedbackRecord]:
    event_ids = [item.id for item in events if item.id is not None]
    detection_ids = [item.id for item in detections.values() if item.id is not None]
    template_hashes = [item.template_hash for item in events if item.template_hash]
    related = AnalystFeedbackRecordStore(session).list_related(
        event_ids=event_ids,
        detection_ids=detection_ids,
        template_hashes=template_hashes,
        limit=2000,
    )
    result: Dict[int, AnalystFeedbackRecord] = {}
    for event in events:
        for item in related:
            if item.event_id == event.id or (event.detection_id and item.detection_id == event.detection_id) or (event.template_hash and item.template_hash == event.template_hash):
                result.setdefault(event.id, item)
                break
    return result


def _suppress_event_detection(session, event: Event, detection: Detection, analyst: Optional[str], notes: Optional[str], task_id: int) -> None:
    FeedbackStore(session).add_feedback(
        Feedback(
            detection_id=detection.id,
            label="fp",
            analyst=analyst,
            notes=notes or f"Suppressed by analyst agent task #{task_id}",
        )
    )
    MemoryStore(session).add_example(make_memory_example(detection, "fp", weight=1.0))
    orchestrator.adjust_pattern_from_feedback(session, detection, "fp")
    event.is_threat = False
    event.threat_type = None
    event.detection_id = None
    event.analysis_state = "non-threat"
    event.analysis_summary = notes or f"Suppressed by analyst agent task #{task_id}"
    event.review_task_id = None
    event.decision_trace = json.dumps(
        {
            "source": "analyst-agent",
            "label": "fp",
            "task_id": task_id,
            "analyst": analyst,
            "notes": notes,
        }
    )
    EventStore(session).update_event(event)


def _confirm_detection(session, detection: Detection, analyst: Optional[str], notes: Optional[str], task_id: int) -> None:
    FeedbackStore(session).add_feedback(
        Feedback(
            detection_id=detection.id,
            label="tp",
            analyst=analyst,
            notes=notes or f"Confirmed during analyst agent task #{task_id}",
        )
    )
    MemoryStore(session).add_example(make_memory_example(detection, "tp", weight=1.5))
    orchestrator.adjust_pattern_from_feedback(session, detection, "tp")


def _promote_event_to_detection(
    session,
    event: Event,
    threat_type: str,
    severity: str,
    analyst: Optional[str],
    notes: Optional[str],
    task_id: int,
    threat_types: Optional[List[str]] = None,
) -> Detection:
    guidance = get_guidance(threat_type)
    normalized_threat_types = orchestrator._merge_threat_types(threat_type, threat_types or [])
    detection = DetectionStore(session).add_detection(
        Detection(
            observed_at=event.event_timestamp or event.created_at.isoformat(),
            source_file=event.source_file,
            run_id=event.run_id,
            line_number=event.line_number,
            threat_type=threat_type,
            severity=severity or guidance["severity"],
            confidence=0.95,
            title=f"Analyst Confirmed {threat_type}",
            description=notes or guidance["explanation"],
            evidence=json.dumps([item for item in [event.request, event.url, event.query] if item] or [event.raw_payload or "analyst-agent"]),
            matched_patterns=event.template_hash or "analyst-agent",
            mitigation=guidance["action"],
            source_ip=event.source_ip,
            hostname=event.service_name,
            event_type="security",
            attack_vector="analyst-agent",
            impact_assessment=threat_type,
            method=event.method,
            status=event.status,
            url=event.url,
            query=event.query,
            user_agent=event.user_agent,
            raw_payload=event.raw_payload,
                decision_trace=json.dumps(
                    {
                        "source": "analyst-agent",
                        "label": "fn",
                        "task_id": task_id,
                        "analyst": analyst,
                        "notes": notes,
                        "threat_types": normalized_threat_types,
                    }
                ),
                template_hash=event.template_hash,
                service_name=event.service_name,
                source_engine="analyst-agent",
        )
    )
    event.is_threat = True
    event.threat_type = threat_type
    event.detection_id = detection.id
    event.analysis_state = "threat"
    event.analysis_summary = notes or guidance["explanation"]
    event.review_task_id = None
    event.decision_trace = json.dumps(
        {
            "source": "analyst-agent",
            "label": "fn",
            "task_id": task_id,
            "detection_id": detection.id,
            "analyst": analyst,
            "notes": notes,
            "threat_types": normalized_threat_types,
        }
    )
    EventStore(session).update_event(event)
    FeedbackStore(session).add_feedback(
        Feedback(
            detection_id=detection.id,
            label="fn",
            analyst=analyst,
            notes=notes or f"Promoted during analyst agent task #{task_id}",
        )
    )
    MemoryStore(session).add_example(make_memory_example(detection, "fn", weight=2.0))
    orchestrator.adjust_pattern_from_feedback(session, detection, "fn")
    return detection


def _storage_snapshot(session) -> Dict[str, Any]:
    input_dir = Path(settings.input_dir)
    processed_dir = Path(settings.input_processed_dir)
    failed_dir = Path(settings.input_failed_dir)
    output_dir = Path("data/output")
    return {
        "runs": len(AgentRunStore(session).list_runs(limit=5000)),
        "events": EventStore(session).count_all(),
        "threats": EventStore(session).count_threats(),
        "under_review": EventStore(session).count_by_state("under-analyst-feedback"),
        "not_a_log": EventStore(session).count_by_state("not-a-log"),
        "tracked_patterns": len(ThreatRuleStore(session).list_rules(limit=5000, enabled_only=False)),
        "threat_types": len(ThreatTaxonomyStore(session).list_names()),
        "baseline_profiles": int(session.exec(select(BaselineProfile)).all().__len__()),
        "field_gate_profiles": int(session.exec(select(FieldGateProfile)).all().__len__()),
        "weight_profiles": int(session.exec(select(FieldWeightProfile)).all().__len__()),
        "reviewed_memory_items": orchestrator.log_memory_store.reviewed_count(),
        "log_memory_items": orchestrator.log_memory_store.count(),
        "agent_change_logs": int(session.exec(select(AgentChangeLog)).all().__len__()),
        "files": {
            "input": _count_files(input_dir),
            "processed": _count_files(processed_dir),
            "failed": _count_files(failed_dir),
            "output": _count_files(output_dir),
        },
        "paths": {
            "input": str(input_dir.resolve()),
            "processed": str(processed_dir.resolve()),
            "failed": str(failed_dir.resolve()),
            "output": str(output_dir.resolve()),
        },
    }


def _count_files(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for item in path.rglob("*") if item.is_file())


def _clear_runtime_files() -> None:
    for raw_path in (settings.input_dir, settings.input_processed_dir, settings.input_failed_dir, "data/output"):
        path = Path(raw_path)
        if not path.exists():
            continue
        for item in path.iterdir():
            if item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
            else:
                item.unlink(missing_ok=True)


def _clear_runtime_database(session) -> None:
    for model in (Feedback, Detection, Event, AgentRun, AnalystAgentTask, AnalystFeedbackRecord):
        session.exec(delete(model))
    session.commit()


def _clear_memory_database(session) -> None:
    for model in (PatternTemplate, MemoryExample, BaselineProfile, FieldWeightProfile, FieldGateProfile, AgentChangeLog):
        session.exec(delete(model))
    for model in (ThreatRuleVersion, ThreatRule):
        session.exec(delete(model))
    session.commit()


def _extract_raw_log(payload: Optional[str]) -> Optional[str]:
    if not payload:
        return None
    parsed = _safe_json_object(payload)
    if parsed:
        if parsed.get("raw"):
            return str(parsed.get("raw"))
        if parsed.get("request_line"):
            return str(parsed.get("request_line"))
    return payload


def _safe_json_object(value: Optional[str]) -> Dict[str, Any]:
    try:
        parsed = json.loads(value or "{}")
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _safe_json_list(value: Optional[str]) -> List[Any]:
    try:
        parsed = json.loads(value or "[]")
    except Exception:
        return []
    return parsed if isinstance(parsed, list) else []


def _frontend_index_response(index_path: Path) -> FileResponse:
    return FileResponse(
        str(index_path),
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )


def _decode_int_list(value: Optional[str]) -> List[int]:
    try:
        parsed = json.loads(value or "[]")
    except Exception:
        return []
    if not isinstance(parsed, list):
        return []
    output: List[int] = []
    for item in parsed:
        try:
            output.append(int(item))
        except Exception:
            continue
    return output


def _safe_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except Exception:
        return None


frontend_dist = Path(settings.frontend_dist_path)
frontend_legacy = Path(settings.frontend_legacy_path)
if frontend_dist.exists():
    @app.get("/")
    def frontend_root_route():
        return _frontend_index_response(frontend_dist / "index.html")

    @app.get("/files")
    def frontend_files_route():
        return _frontend_index_response(frontend_dist / "index.html")

    @app.get("/analyst-feedback")
    def frontend_analyst_feedback_route():
        return _frontend_index_response(frontend_dist / "index.html")

    @app.get("/settings")
    def frontend_settings_route():
        return _frontend_index_response(frontend_dist / "index.html")

    app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")
elif frontend_legacy.exists():
    @app.get("/")
    def frontend_root_legacy_route():
        return _frontend_index_response(frontend_legacy / "index.html")

    @app.get("/files")
    def frontend_files_legacy_route():
        return _frontend_index_response(frontend_legacy / "index.html")

    @app.get("/analyst-feedback")
    def frontend_analyst_feedback_legacy_route():
        return _frontend_index_response(frontend_legacy / "index.html")

    @app.get("/settings")
    def frontend_settings_legacy_route():
        return _frontend_index_response(frontend_legacy / "index.html")

    app.mount("/", StaticFiles(directory=str(frontend_legacy), html=True), name="frontend-legacy")
