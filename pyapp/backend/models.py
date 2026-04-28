from datetime import datetime
from typing import Optional

from sqlmodel import Field, SQLModel


class Detection(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    observed_at: Optional[str] = Field(default=None, index=True)
    source_file: Optional[str] = Field(default=None, index=True)
    run_id: Optional[int] = Field(default=None, index=True)
    line_number: Optional[int] = Field(default=None)
    threat_type: Optional[str] = Field(default=None, index=True)
    severity: Optional[str] = Field(default=None, index=True)
    confidence: Optional[float] = Field(default=None)
    title: Optional[str] = None
    description: Optional[str] = None
    evidence: Optional[str] = None
    matched_patterns: Optional[str] = None
    mitigation: Optional[str] = None
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    hostname: Optional[str] = None
    username: Optional[str] = None
    event_type: Optional[str] = None
    attack_vector: Optional[str] = None
    impact_assessment: Optional[str] = None
    method: Optional[str] = None
    status: Optional[int] = None
    url: Optional[str] = None
    query: Optional[str] = None
    user_agent: Optional[str] = None
    raw_payload: Optional[str] = None
    decision_trace: Optional[str] = None
    template_hash: Optional[str] = Field(default=None, index=True)
    service_name: Optional[str] = Field(default=None, index=True)
    source_engine: Optional[str] = Field(default=None, index=True)


class Event(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    source_file: Optional[str] = Field(default=None, index=True)
    run_id: Optional[int] = Field(default=None, index=True)
    line_number: Optional[int] = Field(default=None)
    request: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None
    query: Optional[str] = None
    status: Optional[int] = None
    user_agent: Optional[str] = None
    raw_payload: Optional[str] = None
    is_threat: bool = Field(default=False, index=True)
    threat_type: Optional[str] = Field(default=None, index=True)
    detection_id: Optional[int] = Field(default=None, index=True)
    decision_trace: Optional[str] = None
    source_ip: Optional[str] = Field(default=None, index=True)
    event_timestamp: Optional[str] = Field(default=None, index=True)
    service_name: Optional[str] = Field(default=None, index=True)
    template_hash: Optional[str] = Field(default=None, index=True)
    review_signature: Optional[str] = Field(default=None, index=True)
    feature_json: Optional[str] = None
    analysis_state: str = Field(default="non-threat", index=True)
    review_task_id: Optional[int] = Field(default=None, index=True)
    anomaly_score: Optional[float] = Field(default=None)
    analysis_summary: Optional[str] = None


class Feedback(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    detection_id: int = Field(default=0, index=True)
    label: str = Field(description="tp|fp|fn")
    analyst: Optional[str] = None
    notes: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)


class MemoryExample(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    threat_type: str = Field(index=True)
    severity: Optional[str] = None
    label: str = Field(description="tp|fn|fp")
    weight: float = Field(default=1.0)
    event_json: str
    summary: Optional[str] = None
    source: Optional[str] = None
    detection_id: Optional[int] = None


class AgentRun(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    started_at: datetime = Field(default_factory=datetime.utcnow)
    finished_at: Optional[datetime] = None
    status: str = Field(default="running")
    source_file: Optional[str] = None
    run_key: Optional[str] = Field(default=None, index=True)
    processed_events: int = 0
    detections: int = 0
    notes: Optional[str] = None


class AnalystAgentTask(SQLModel, table=True):
    __tablename__ = "analyst_agent_task"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow, index=True)
    status: str = Field(default="open", index=True)
    task_type: str = Field(default="pattern-fp-review", index=True)
    title: str
    prompt: Optional[str] = None
    template_hash: Optional[str] = Field(default=None, index=True)
    threat_type: Optional[str] = Field(default=None, index=True)
    analyst: Optional[str] = None
    notes: Optional[str] = None
    payload_json: Optional[str] = None
    result_json: Optional[str] = None


class AnalystFeedbackRecord(SQLModel, table=True):
    __tablename__ = "analyst_feedback_record"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow, index=True)
    status: str = Field(default="active", index=True)
    target_type: str = Field(index=True)
    target_ref: Optional[str] = Field(default=None, index=True)
    detection_id: Optional[int] = Field(default=None, index=True)
    event_id: Optional[int] = Field(default=None, index=True)
    template_hash: Optional[str] = Field(default=None, index=True)
    label: str = Field(description="tp|fp|fn")
    threat_type: Optional[str] = Field(default=None, index=True)
    severity: Optional[str] = Field(default=None, index=True)
    analyst: Optional[str] = None
    notes: Optional[str] = None
    exact_pattern: Optional[str] = None
    selected_event_ids_json: Optional[str] = None
    task_id: Optional[int] = Field(default=None, index=True)
    metadata_json: Optional[str] = None


class PatternTemplate(SQLModel, table=True):
    __tablename__ = "pattern_template"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow, index=True)
    template_hash: str = Field(index=True)
    template_text: str
    service_name: Optional[str] = Field(default=None, index=True)
    method: Optional[str] = Field(default=None, index=True)
    endpoint: Optional[str] = Field(default=None, index=True)
    feature_json: Optional[str] = None
    threat_type: Optional[str] = Field(default=None, index=True)
    confidence: Optional[float] = None
    hit_count: int = Field(default=0)
    source: Optional[str] = Field(default=None, index=True)
    embedding_model: Optional[str] = None
    metadata_json: Optional[str] = None


class ThreatTaxonomy(SQLModel, table=True):
    __tablename__ = "threat_taxonomy"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow, index=True)
    canonical_name: str = Field(index=True, unique=True)
    attack_kind_summary: Optional[str] = None
    status: str = Field(default="active", index=True)
    metadata_json: Optional[str] = None


class ThreatRule(SQLModel, table=True):
    __tablename__ = "threat_rule"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow, index=True)
    threat_type: str = Field(index=True)
    attack_kind: Optional[str] = Field(default=None, index=True)
    target_field: str = Field(index=True)
    regex: str
    flags: Optional[str] = None
    field_weights_json: Optional[str] = None
    required_conditions_json: Optional[str] = None
    suppressor_conditions_json: Optional[str] = None
    status_code_policy_json: Optional[str] = None
    validation_stats_json: Optional[str] = None
    enabled: bool = Field(default=True, index=True)
    last_validated_at: Optional[datetime] = Field(default=None, index=True)
    metadata_json: Optional[str] = None


class ThreatRuleVersion(SQLModel, table=True):
    __tablename__ = "threat_rule_version"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    rule_id: int = Field(index=True)
    version_number: int = Field(default=1)
    threat_type: str = Field(index=True)
    attack_kind: Optional[str] = Field(default=None, index=True)
    target_field: str
    regex: str
    flags: Optional[str] = None
    field_weights_json: Optional[str] = None
    required_conditions_json: Optional[str] = None
    suppressor_conditions_json: Optional[str] = None
    status_code_policy_json: Optional[str] = None
    validation_stats_json: Optional[str] = None
    reason: Optional[str] = None
    changed_by: Optional[str] = None


class FieldGateProfile(SQLModel, table=True):
    __tablename__ = "field_gate_profile"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow, index=True)
    field_name: str = Field(index=True, unique=True)
    description: Optional[str] = None
    profile_json: Optional[str] = None


class AgentChangeLog(SQLModel, table=True):
    __tablename__ = "agent_change_log"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    task_id: Optional[int] = Field(default=None, index=True)
    change_type: str = Field(index=True)
    threat_type: Optional[str] = Field(default=None, index=True)
    rule_id: Optional[int] = Field(default=None, index=True)
    old_regex: Optional[str] = None
    new_regex: Optional[str] = None
    summary_json: Optional[str] = None
    status: str = Field(default="completed", index=True)


class FieldWeightProfile(SQLModel, table=True):
    __tablename__ = "field_weight_profile"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow, index=True)
    profile_key: str = Field(default="global", index=True, unique=True)
    threat_weights_json: Optional[str] = None
    safe_weights_json: Optional[str] = None
    multipliers_json: Optional[str] = None
    training_counts_json: Optional[str] = None


class BaselineProfile(SQLModel, table=True):
    __tablename__ = "baseline_profile"

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow, index=True)
    scope_key: str = Field(index=True, unique=True)
    service_name: Optional[str] = Field(default=None, index=True)
    host_name: Optional[str] = Field(default=None, index=True)
    daemon: Optional[str] = Field(default=None, index=True)
    sample_count: int = Field(default=0)
    stats_json: Optional[str] = None
