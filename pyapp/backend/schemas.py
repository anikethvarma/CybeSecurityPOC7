from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class FnFeedbackPayload(BaseModel):
    threat_type: str
    severity: Optional[str] = "Medium"
    notes: Optional[str] = None
    analyst: Optional[str] = None
    event_id: Optional[int] = None
    raw: Optional[str] = None
    event: Optional[Dict[str, Any]] = None
    source: Optional[str] = None


class FeedbackActionResponse(BaseModel):
    status: str
    label: str
    detection_id: Optional[int] = None
    event_id: Optional[int] = None
    threat_type: Optional[str] = None
    message: Optional[str] = None


class FileUploadResponse(BaseModel):
    status: str
    source_file: str
    run_id: Optional[int] = None
    run_key: Optional[str] = None
    processed_events: int
    detections: int
    report_url: str


class RuntimeSettingsPayload(BaseModel):
    ollama_endpoint: Optional[str] = None
    ollama_model: Optional[str] = None
    embedding_model: Optional[str] = None
    llm_trigger_score: Optional[float] = None
    llm_max_ratio: Optional[float] = None


class IngestLogPayload(BaseModel):
    raw: Optional[str] = None
    timestamp: Optional[str] = None
    source_ip: Optional[str] = None
    endpoint: Optional[str] = None
    method: Optional[str] = None
    query_string: Optional[str] = None
    payload: Optional[str] = None
    status_code: Optional[int] = None
    user_agent: Optional[str] = None
    service_name: Optional[str] = None
    headers: Dict[str, Any] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class IngestBatchPayload(BaseModel):
    logs: List[IngestLogPayload] = Field(default_factory=list)
    await_completion: bool = True


class ThreatFindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: Optional[int] = None
    threat_type: str
    threat_types: List[str] = Field(default_factory=list)
    confidence: float
    evidence: List[str]
    source_ip: str
    endpoint: str
    timestamp: str
    explanation: str
    recommended_action: str
    severity: Optional[str] = None
    service_name: Optional[str] = None
    template_hash: Optional[str] = None
    detection_source: Optional[str] = None
    source_file: Optional[str] = None
    rule_hits: List[Dict[str, Any]] = Field(default_factory=list)
    field_contributions: Dict[str, Any] = Field(default_factory=dict)
    gate_results: Dict[str, Any] = Field(default_factory=dict)
    suppressor_results: Dict[str, Any] = Field(default_factory=dict)
    neighbor_matches: List[Dict[str, Any]] = Field(default_factory=list)
    review_status: Dict[str, Any] = Field(default_factory=dict)


class TimelineEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: str
    source_ip: str
    endpoint: str
    threat_type: Optional[str] = None
    status_code: Optional[int] = None
    service_name: Optional[str] = None
    template_hash: Optional[str] = None
    detection_id: Optional[int] = None
    source_file: Optional[str] = None
    is_threat: bool = False


class InvestigationRecordResponse(BaseModel):
    id: int
    detection_id: Optional[int] = None
    run_id: Optional[int] = None
    timestamp: str
    source_file: Optional[str] = None
    line_number: Optional[int] = None
    source_ip: str = ""
    endpoint: str = ""
    method: Optional[str] = None
    status_code: Optional[int] = None
    service_name: Optional[str] = None
    is_threat: bool = False
    threat_type: Optional[str] = None
    threat_types: List[str] = Field(default_factory=list)
    severity: Optional[str] = None
    confidence: Optional[float] = None
    detection_source: Optional[str] = None
    analyst_verdict: Optional[str] = None
    analyst_notes: Optional[str] = None
    template_hash: Optional[str] = None
    review_signature: Optional[str] = None
    title: Optional[str] = None
    explanation: Optional[str] = None
    recommended_action: Optional[str] = None
    evidence: List[str] = Field(default_factory=list)
    request: Optional[str] = None
    query: Optional[str] = None
    user_agent: Optional[str] = None
    raw_log: Optional[str] = None
    raw_payload: Optional[str] = None
    normalized_log: Dict[str, Any] = Field(default_factory=dict)
    feedback_json: Dict[str, Any] = Field(default_factory=dict)
    analysis_state: str = "non-threat"
    review_task_id: Optional[int] = None
    anomaly_score: Optional[float] = None
    analysis_summary: Optional[str] = None
    rule_hits: List[Dict[str, Any]] = Field(default_factory=list)
    field_contributions: Dict[str, Any] = Field(default_factory=dict)
    gate_results: Dict[str, Any] = Field(default_factory=dict)
    suppressor_results: Dict[str, Any] = Field(default_factory=dict)
    neighbor_matches: List[Dict[str, Any]] = Field(default_factory=list)
    review_status: Dict[str, Any] = Field(default_factory=dict)


class InvestigationPageResponse(BaseModel):
    page: int
    page_size: int
    total: int
    items: List[InvestigationRecordResponse] = Field(default_factory=list)


class PatternTemplateResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    template_hash: str
    template_text: str
    threat_type: Optional[str] = None
    confidence: float = 0.0
    hit_count: int = 0
    service_name: Optional[str] = None
    endpoint: Optional[str] = None
    method: Optional[str] = None
    source: Optional[str] = None
    updated_at: datetime
    analyst_override: Dict[str, Any] = Field(default_factory=dict)
    memory_summary: Dict[str, Any] = Field(default_factory=dict)


class ThreatRuleResponse(BaseModel):
    id: int
    threat_type: str
    attack_kind: Optional[str] = None
    target_field: str
    regex: str
    flags: Optional[str] = None
    enabled: bool = True
    field_weights: Dict[str, float] = Field(default_factory=dict)
    required_conditions: List[Dict[str, Any]] = Field(default_factory=list)
    suppressor_conditions: List[Dict[str, Any]] = Field(default_factory=list)
    status_code_policy: Dict[str, Any] = Field(default_factory=dict)
    validation_stats: Dict[str, Any] = Field(default_factory=dict)
    last_validated_at: Optional[datetime] = None
    updated_at: datetime
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ThreatCatalogEntryResponse(BaseModel):
    threat_type: str
    attack_kind: Optional[str] = None
    rules: List[ThreatRuleResponse] = Field(default_factory=list)


class FileReportResponse(BaseModel):
    source_file: str
    generated_at: str
    total_records: int
    total_threats: int
    total_non_threats: int
    total_under_review: int = 0
    total_not_a_log: int = 0
    run_id: Optional[int] = None
    run_status: Optional[str] = None
    processed_events: int = 0
    detections: int = 0
    threats: List[ThreatFindingResponse] = Field(default_factory=list)
    normalized_logs: List[Dict[str, Any]] = Field(default_factory=list)
    records: List[InvestigationRecordResponse] = Field(default_factory=list)
    analyst_feedback: List["AnalystFeedbackRecordResponse"] = Field(default_factory=list)


class PlatformMetricsResponse(BaseModel):
    processed_events: int = 0
    detections: int = 0
    llm_calls: int = 0
    llm_ratio: float = 0.0
    tracked_patterns: int = 0
    queued_events: int = 0
    embeddings_generated: int = 0
    template_cache_hits: int = 0
    recent_incidents: int = 0
    under_review: int = 0
    not_a_log: int = 0
    reviewed_memory_items: int = 0
    reviewed_log_vectors: int = 0
    threat_rules: int = 0


class FeedbackPayload(BaseModel):
    detection_id: int
    label: str
    analyst: Optional[str] = None
    notes: Optional[str] = None


class PatternFeedbackTaskCreatePayload(BaseModel):
    template_hash: str
    label: str = "fp"
    analyst: Optional[str] = None
    notes: Optional[str] = None


class LogFeedbackTaskCreatePayload(BaseModel):
    event_id: int
    label: str
    analyst: Optional[str] = None
    notes: Optional[str] = None
    threat_type: Optional[str] = None
    severity: Optional[str] = None


class LogFeedbackPayload(BaseModel):
    event_id: int
    label: str
    notes: Optional[str] = None


class AgentReclassifyPayload(BaseModel):
    event_id: int


class AgentFeedbackRepairPayload(BaseModel):
    feedback_id: Optional[int] = None
    event_id: Optional[int] = None
    detection_id: Optional[int] = None
    label: Optional[str] = None
    analyst: Optional[str] = None
    notes: Optional[str] = None
    threat_type: Optional[str] = None
    severity: Optional[str] = None


class AnalystEventDecisionPayload(BaseModel):
    event_id: int
    decision: str


class PatternFeedbackTaskResolvePayload(BaseModel):
    analyst: Optional[str] = None
    notes: Optional[str] = None
    pattern_hint: Optional[str] = None
    threat_type: Optional[str] = None
    severity: Optional[str] = None
    exact_pattern: Optional[str] = None
    selected_event_ids: List[int] = Field(default_factory=list)
    event_decisions: List[AnalystEventDecisionPayload] = Field(default_factory=list)


class ProgressStepResponse(BaseModel):
    key: str
    title: str
    status: str
    detail: Optional[str] = None


class ImpactedLogResponse(BaseModel):
    event_id: int
    detection_id: Optional[int] = None
    decision: str
    reason: Optional[str] = None
    record: Optional[InvestigationRecordResponse] = None


class PlatformSettingsResponse(BaseModel):
    runtime: Dict[str, Any] = Field(default_factory=dict)
    storage: Dict[str, Any] = Field(default_factory=dict)


class StorageCleanupPayload(BaseModel):
    mode: str


class AnalystFeedbackUpdatePayload(BaseModel):
    analyst: Optional[str] = None
    notes: Optional[str] = None
    threat_type: Optional[str] = None
    severity: Optional[str] = None
    exact_pattern: Optional[str] = None
    label: Optional[str] = None
    status: Optional[str] = None
    selected_event_ids: Optional[List[int]] = None


class AnalystFeedbackRecordResponse(BaseModel):
    id: int
    created_at: datetime
    updated_at: datetime
    status: str
    target_type: str
    target_ref: Optional[str] = None
    detection_id: Optional[int] = None
    event_id: Optional[int] = None
    template_hash: Optional[str] = None
    label: str
    threat_type: Optional[str] = None
    severity: Optional[str] = None
    analyst: Optional[str] = None
    notes: Optional[str] = None
    exact_pattern: Optional[str] = None
    selected_event_ids: List[int] = Field(default_factory=list)
    task_id: Optional[int] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    progress: List[ProgressStepResponse] = Field(default_factory=list)
    impacted_logs: List[ImpactedLogResponse] = Field(default_factory=list)


class AnalystAgentTaskResponse(BaseModel):
    id: int
    created_at: datetime
    updated_at: datetime
    status: str
    task_type: str
    title: str
    prompt: Optional[str] = None
    template_hash: Optional[str] = None
    threat_type: Optional[str] = None
    analyst: Optional[str] = None
    notes: Optional[str] = None
    candidate_records: List[InvestigationRecordResponse] = Field(default_factory=list)
    payload: Dict[str, Any] = Field(default_factory=dict)
    result: Dict[str, Any] = Field(default_factory=dict)
    progress: List[ProgressStepResponse] = Field(default_factory=list)
    impacted_logs: List[ImpactedLogResponse] = Field(default_factory=list)


FileReportResponse.model_rebuild()
