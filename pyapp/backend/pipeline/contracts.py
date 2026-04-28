import json
from dataclasses import dataclass, field
from typing import Any, Dict, List

REGEX_NORMALIZED_FIELDS = [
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
]


@dataclass
class NormalizedLog:
    timestamp: str
    source_ip: str
    endpoint: str
    method: str
    query_string: str
    payload: str
    status_code: int
    user_agent: str
    service_name: str
    request_line: str
    raw: str
    headers: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    query_params: Dict[str, str] = field(default_factory=dict)
    structured_fields: Dict[str, str] = field(default_factory=dict)
    is_structured_log: bool = False

    def routing_key(self) -> str:
        return f"{self.service_name}:{self.method}:{self.endpoint}"

    def _embedding_metadata(self) -> Dict[str, Any]:
        metadata = dict(self.metadata or {})
        decoded = metadata.get("decoded")
        if isinstance(decoded, dict):
            metadata["decoded"] = {
                key: value
                for key, value in decoded.items()
                if key not in {"raw", "raw_log", "message"}
            }
        for key in ("source_file", "source_line"):
            metadata.pop(key, None)
        return metadata

    def _regex_only_json(self) -> Dict[str, Any]:
        if self.structured_fields:
            return dict(self.structured_fields)
        metadata = self._embedding_metadata()
        decoded = metadata.get("decoded") if isinstance(metadata, dict) else {}
        decoded = decoded if isinstance(decoded, dict) else {}
        regex_keys = REGEX_NORMALIZED_FIELDS
        if not decoded or not any(key in decoded for key in regex_keys):
            return {}
        return {key: str(decoded.get(key) or "-") for key in regex_keys}

    def as_embedding_json(self) -> Dict[str, Any]:
        regex_payload = self._regex_only_json()
        if regex_payload:
            return regex_payload
        if not self.is_structured_log:
            return {
                "LogKind": "not-a-log",
                "raw_preview": (self.raw or "")[:240],
                "token_count": len((self.raw or "").split()),
                "service_name": self.service_name,
            }
        payload = {
            "timestamp": self.timestamp,
            "source_ip": self.source_ip,
            "endpoint": self.endpoint,
            "method": self.method,
            "query_string": self.query_string,
            "payload": self.payload,
            "status_code": self.status_code,
            "user_agent": self.user_agent,
            "service_name": self.service_name,
            "request_line": self.request_line,
            "headers": self.headers,
            "query_params": self.query_params,
        }
        metadata = self._embedding_metadata()
        if metadata:
            payload["metadata"] = metadata
        return payload

    def as_similarity_fields(self) -> Dict[str, Any]:
        payload = self._regex_only_json()
        if payload:
            return payload
        return {"LogKind": "not-a-log", "raw_preview": (self.raw or "")[:240]}


@dataclass
class TemplateMatch:
    template_hash: str
    template_text: str
    tokens: List[str]
    cache_hit: bool


@dataclass
class SimilarityMatch:
    template_hash: str
    threat_type: str
    score: float
    template_text: str
    source: str
    support_count: int = 1
    analyst_support: int = 0
    decision: str = "unknown"
    safe_support: int = 0
    not_log_support: int = 0
    confidence_prior: float = 0.0
    exact_pattern: str = ""


@dataclass
class MemoryHit:
    memory_key: str
    score: float
    analysis_state: str
    threat_type: str = ""
    threat_types: List[str] = field(default_factory=list)
    template_hash: str = ""
    event_id: int = 0
    run_id: int = 0
    source_file: str = ""
    reviewed: bool = False
    source: str = "log-memory"
    explanation: str = ""
    severity: str = ""
    exact_pattern: str = ""
    review_signature: str = ""
    normalized_log: Dict[str, Any] = field(default_factory=dict)
    field_vectors: Dict[str, List[float]] = field(default_factory=dict)


@dataclass
class EpisodeHit:
    episode_key: str
    score: float
    predominant_state: str
    threat_type: str = ""
    support_count: int = 0
    reviewed_count: int = 0
    run_id: int = 0
    source_file: str = ""
    template_hash: str = ""
    service_name: str = ""
    source_ip: str = ""
    related_event_ids: List[int] = field(default_factory=list)
    exact_pattern: str = ""


@dataclass
class FeatureVector:
    signal_tokens: Dict[str, List[str]]
    numeric_features: Dict[str, float]
    flags: Dict[str, bool]
    candidate_threats: List[str]
    risk_score: float

    def top_signals(self, limit: int = 6) -> List[str]:
        output: List[str] = []
        for label, values in self.signal_tokens.items():
            for value in values[:2]:
                output.append(f"{label}:{value}")
        return output[:limit]

    def as_json(self) -> Dict[str, Any]:
        return {
            "signal_tokens": self.signal_tokens,
            "numeric_features": self.numeric_features,
            "flags": self.flags,
            "candidate_threats": self.candidate_threats,
            "risk_score": self.risk_score,
        }

    def to_embedding_text(self, event: NormalizedLog, template: TemplateMatch) -> str:
        payload = {
            "normalized_log": event.as_embedding_json(),
            "template": {
                "template_hash": template.template_hash,
                "template_text": template.template_text,
            },
            "feature_vector": self.as_json(),
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True)

    def to_reasoning_payload(
        self,
        event: NormalizedLog,
        template: TemplateMatch,
        memory_summary: Dict[str, Any],
        rule_hits: List[Dict[str, Any]],
        vector_hits: List[SimilarityMatch],
    ) -> Dict[str, Any]:
        return {
            "normalized_log": event.as_embedding_json(),
            "service_name": event.service_name,
            "timestamp": event.timestamp,
            "source_ip": event.source_ip,
            "endpoint": event.endpoint,
            "method": event.method,
            "status_code": event.status_code,
            "template_hash": template.template_hash,
            "template": template.template_text,
            "feature_vector": self.as_json(),
            "memory_summary": memory_summary,
            "rule_candidates": rule_hits,
            "vector_candidates": [
                {
                    "template_hash": item.template_hash,
                    "threat_type": item.threat_type,
                    "score": item.score,
                    "source": item.source,
                    "support_count": item.support_count,
                    "analyst_support": item.analyst_support,
                }
                for item in vector_hits
            ],
        }


@dataclass
class ThreatDecision:
    threat_type: str
    threat_types: List[str]
    confidence: float
    evidence: List[str]
    explanation: str
    recommended_action: str
    severity: str
    detection_source: str
    source_ip: str
    endpoint: str
    timestamp: str
    service_name: str
    template_hash: str
    rule_hits: List[Dict[str, Any]] = field(default_factory=list)
    vector_hits: List[SimilarityMatch] = field(default_factory=list)
    llm_payload: Dict[str, Any] = field(default_factory=dict)
    analysis_state: str = "threat"
    needs_analyst_review: bool = False
    anomaly_score: float = 0.0
    memory_signal: Dict[str, Any] = field(default_factory=dict)
    rule_hits: List[Dict[str, Any]] = field(default_factory=list)
    field_contributions: Dict[str, Any] = field(default_factory=dict)
    gate_results: Dict[str, Any] = field(default_factory=dict)
    suppressor_results: Dict[str, Any] = field(default_factory=dict)
    neighbor_matches: List[Dict[str, Any]] = field(default_factory=list)
    review_status: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PipelineMetrics:
    processed_events: int = 0
    detections: int = 0
    llm_calls: int = 0
    embeddings_generated: int = 0
    template_cache_hits: int = 0
    reviewed_log_vectors: int = 0

    def llm_ratio(self) -> float:
        if self.processed_events <= 0:
            return 0.0
        return round(self.llm_calls / self.processed_events, 5)
