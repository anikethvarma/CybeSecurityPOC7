import hashlib
import json
import re
from typing import Any, Callable, Dict, List, Optional

from ..models import AnalystAgentTask, Detection, Event, PatternTemplate
from ..store import (
    AgentChangeLogStore,
    AnalystAgentTaskStore,
    BaselineProfileStore,
    DetectionStore,
    EventStore,
    FieldWeightStore,
    PatternStore,
    ThreatRuleStore,
    ThreatTaxonomyStore,
)
from .analyst_agent import CyberAnalystAgent
from .contracts import PipelineMetrics, ThreatDecision
from .embeddings import LogMemoryStore
from .normalization import LogNormalizer
from .recommendations import get_guidance
from .similarity_engine import FastSimilarityEngine
from .templating import TemplateExtractor
from .threat_rule_engine import ThreatRuleEngine


class _NullVectorStore:
    def count(self) -> int:
        return 0

    def clear(self) -> None:
        return None

    def search(self, *_args, **_kwargs) -> List[Any]:
        return []

    def get(self, *_args, **_kwargs) -> Optional[Dict[str, Any]]:
        return None

    def update_metadata(self, *_args, **_kwargs) -> None:
        return None

    def add(self, *_args, **_kwargs) -> None:
        return None


class _LegacyPatternView:
    def summary(self, pattern: Optional[PatternTemplate]) -> Dict[str, Any]:
        if not pattern:
            return {}
        try:
            metadata = json.loads(pattern.metadata_json or "{}")
        except Exception:
            metadata = {}
        return {
            "template_hash": pattern.template_hash,
            "threat_type": pattern.threat_type,
            "source": pattern.source,
            "last_normalized_fields": metadata.get("last_normalized_fields") if isinstance(metadata.get("last_normalized_fields"), dict) else {},
        }

    def memory_payload(self, pattern: Optional[PatternTemplate]) -> Dict[str, Any]:
        return self.summary(pattern)

    def regex_only_event_view(self, event: Event) -> Dict[str, Any]:
        try:
            payload = json.loads(event.feature_json or "{}")
        except Exception:
            payload = {}
        return payload if isinstance(payload, dict) else {}

    def build_event_view(self, event: Event) -> Dict[str, Any]:
        return self.regex_only_event_view(event)

    def build_review_examples(
        self,
        records: List[Dict[str, Any]],
        event_decision_map: Dict[int, str],
        threat_type: Optional[str],
        exact_pattern: Optional[str],
    ) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        threat_examples: List[Dict[str, Any]] = []
        safe_examples: List[Dict[str, Any]] = []
        for item in records:
            event = item.get("event")
            detection = item.get("detection")
            if not isinstance(event, Event) or event.id is None:
                continue
            decision = str(event_decision_map.get(event.id) or "").strip()
            if decision not in {"threat", "non-threat", "not-a-log"}:
                continue
            decision_trace = {}
            try:
                decision_trace = json.loads(
                    detection.decision_trace if isinstance(detection, Detection) and detection and detection.decision_trace else event.decision_trace or "{}"
                )
            except Exception:
                decision_trace = {}
            example = {
                "event_id": event.id,
                "detection_id": detection.id if isinstance(detection, Detection) and detection.id is not None else None,
                "decision": decision,
                "threat_type": threat_type or event.threat_type or (detection.threat_type if isinstance(detection, Detection) else None),
                "exact_pattern": exact_pattern,
                "normalized_log": self.build_event_view(event),
                "score_breakdown": decision_trace.get("score_breakdown") if isinstance(decision_trace.get("score_breakdown"), dict) else {},
                "regex_matches": decision_trace.get("regex_matches") if isinstance(decision_trace.get("regex_matches"), list) else [],
                "missing_fields": [key for key, value in self.build_event_view(event).items() if str(value or "").strip() in {"", "-"}],
                "reviewed_at": event.created_at.isoformat(),
            }
            if decision == "threat":
                threat_examples.append(example)
            else:
                safe_examples.append(example)
        return threat_examples, safe_examples


class DetectionOrchestrator:
    def __init__(self):
        self.normalizer = LogNormalizer()
        self.template_extractor = TemplateExtractor()
        self.rule_engine = ThreatRuleEngine()
        self.similarity_engine = FastSimilarityEngine()
        self.analyst_agent = CyberAnalystAgent()
        self.log_memory_store = LogMemoryStore()
        self.vector_store = _NullVectorStore()
        self.incident_episode_store = _NullVectorStore()
        self.memory_agent = _LegacyPatternView()
        self.metrics = PipelineMetrics()

    def reload_vector_store(self) -> None:
        self.log_memory_store = LogMemoryStore()

    async def process_batch(self, logs, session, progress_callback: Optional[Callable[..., None]] = None) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for payload in logs:
            result = await self.process_log(payload, session, progress_callback=progress_callback)
            if result.get("finding"):
                results.append(result)
        return results

    async def process_log(self, payload, session, progress_callback: Optional[Callable[..., None]] = None) -> Dict[str, Any]:
        normalized = self.normalizer.normalize(payload)
        line_number = normalized.metadata.get("source_line")
        if progress_callback:
            progress_callback(
                "event.normalized",
                line_number=line_number,
                endpoint=normalized.endpoint,
                source_ip=normalized.source_ip,
            )
        template = self.template_extractor.extract(normalized)
        if template.cache_hit:
            self.metrics.template_cache_hits += 1

        pattern_store = PatternStore(session)
        detection_store = DetectionStore(session)
        event_store = EventStore(session)
        weight_store = FieldWeightStore(session)
        baseline_store = BaselineProfileStore(session)
        taxonomy_store = ThreatTaxonomyStore(session)
        rule_store = ThreatRuleStore(session)

        normalized_fields = self.similarity_engine.normalize_fields(normalized)
        review_signature = self.review_signature(normalized_fields)
        pattern_store.upsert_pattern(
            PatternTemplate(
                template_hash=template.template_hash,
                template_text=template.template_text,
                service_name=normalized.service_name,
                method=normalized.method,
                endpoint=normalized.endpoint,
                feature_json=json.dumps(normalized_fields),
                threat_type=None,
                confidence=0.0,
                hit_count=1,
                source="template-cache",
                embedding_model="log-embedding",
                metadata_json=json.dumps({"last_normalized_fields": normalized_fields}),
            )
        )

        if "LogKind" in normalized_fields:
            decision = self._build_not_a_log_decision(normalized, template)
            event_obj = event_store.add_event(self._build_event(normalized, normalized_fields, template, decision, None))
            if progress_callback:
                progress_callback(
                    "event.persisted",
                    event_id=event_obj.id,
                    line_number=line_number,
                    analysis_state=decision.analysis_state,
                    review_signature=review_signature,
                )
            self.metrics.processed_events += 1
            return {
                "finding": None,
                "event": event_obj,
                "decision": decision,
                "template": template,
                "memory": {},
                "review_signature": review_signature,
            }

        field_vectors = self.similarity_engine.build_field_vectors(normalized_fields)
        aggregate_vector = self.similarity_engine.aggregate_vector(field_vectors)
        if aggregate_vector:
            self.metrics.embeddings_generated += 1

        rules = rule_store.list_rules(limit=1000, enabled_only=True)
        rule_signal = self.rule_engine.evaluate(normalized_fields, rules)
        if progress_callback:
            progress_callback(
                "rules.evaluated",
                line_number=line_number,
                top_threat_type=rule_signal.get("top_threat_type"),
                rule_hits=len(rule_signal.get("rule_hits") or []),
            )

        scope_key = self.similarity_engine.baseline_scope_key(normalized, normalized_fields)
        baseline_profile = baseline_store.load_stats(scope_key)
        baseline_deviations = self.similarity_engine._baseline_deviations(normalized_fields, baseline_profile)  # noqa: SLF001
        anomaly_score = self._aggregate_anomaly(baseline_deviations)
        if progress_callback:
            progress_callback(
                "anomaly.scored",
                line_number=line_number,
                anomaly_score=anomaly_score,
            )
        _ = weight_store.load_profile(self.similarity_engine.field_names)
        reviewed_hits = self.log_memory_store.search(aggregate_vector, k=12, reviewed_only=True) if aggregate_vector else []
        reviewed_exact = self.log_memory_store.find_latest_reviewed_by_signature(review_signature)
        template_override = pattern_store.get_analyst_override(template.template_hash)
        neighbor_matches: List[Dict[str, Any]] = []
        log_hits = reviewed_hits
        decision = None

        if reviewed_exact:
            exact_hit = self.log_memory_store._to_hit(reviewed_exact, 1.0)  # noqa: SLF001
            neighbor_matches = self._neighbor_matches([exact_hit])
            decision = self._decision_from_reviewed_memory(
                normalized=normalized,
                template=template,
                rule_signal=rule_signal,
                baseline_deviations=baseline_deviations,
                hits=[exact_hit],
                label="exact-signature",
            )
            if progress_callback:
                progress_callback(
                    "review_memory.exact_hit",
                    line_number=line_number,
                    matched_state=exact_hit.analysis_state,
                    matched_event_id=exact_hit.event_id,
                    review_signature=review_signature,
                )
        elif self._template_override_applies(template_override):
            decision = self._decision_from_template_override(
                normalized=normalized,
                template=template,
                rule_signal=rule_signal,
                baseline_deviations=baseline_deviations,
                template_override=template_override or {},
            )
            if decision:
                neighbor_matches = decision.neighbor_matches
                if progress_callback:
                    progress_callback(
                        "review_memory.template_hit",
                        line_number=line_number,
                        matched_state=decision.analysis_state,
                        template_hash=template.template_hash,
                        review_signature=review_signature,
                    )
        else:
            decision = self._decision_from_reviewed_neighbors(
                normalized=normalized,
                template=template,
                rule_signal=rule_signal,
                baseline_deviations=baseline_deviations,
                reviewed_hits=reviewed_hits,
            )
            if progress_callback:
                progress_callback(
                    "review_memory.vector_checked",
                    line_number=line_number,
                    reviewed_hits=len(reviewed_hits),
                    reused=bool(decision),
                    best_score=max([float(hit.score or 0.0) for hit in reviewed_hits[:3]] or [0.0]),
                )
            if decision:
                neighbor_matches = decision.neighbor_matches

        if decision is None:
            log_hits = self.log_memory_store.search(aggregate_vector, k=12) if aggregate_vector else []
            neighbor_matches = self._neighbor_matches(log_hits)
            neighbor_scores = self._neighbor_scores(log_hits)
            decision = self._combine_signals(
                normalized=normalized,
                template=template,
                rule_signal=rule_signal,
                neighbor_matches=neighbor_matches,
                neighbor_scores=neighbor_scores,
                baseline_deviations=baseline_deviations,
                anomaly_score=anomaly_score,
            )

        agent_result = None
        llm_trigger_reason = ""
        candidate_records: List[Dict[str, Any]] = []
        catalog_change: Dict[str, Any] = {}
        if decision.analysis_state == "under-analyst-feedback":
            trigger_record = {
                "event_id": 0,
                "analysis_state": "under-analyst-feedback",
                "threat_type": decision.threat_type,
                "confidence": decision.confidence,
                "template_hash": template.template_hash,
                "endpoint": normalized.endpoint,
                "normalized_log": normalized_fields,
                "raw_log": normalized.raw,
                "review_signature": review_signature,
            }
            candidate_records = [
                {
                    "event_id": hit.event_id,
                    "run_id": hit.run_id,
                    "source_file": hit.source_file,
                    "analysis_state": hit.analysis_state,
                    "threat_type": hit.threat_type,
                    "threat_types": hit.threat_types,
                    "confidence": hit.score,
                    "template_hash": hit.template_hash,
                    "normalized_log": hit.normalized_log,
                    "raw_log": "",
                    "review_signature": hit.review_signature,
                }
                for hit in log_hits[:16]
            ]
            llm_trigger_reason = self._llm_trigger_reason(rule_signal, anomaly_score, reviewed_hits, log_hits)
            if progress_callback:
                progress_callback(
                    "agent.started",
                    line_number=line_number,
                    llm_trigger_reason=llm_trigger_reason,
                    candidate_count=len(candidate_records),
                    review_signature=review_signature,
                )
            self.metrics.llm_calls += 1
            agent_result = self.analyst_agent.classify_low_confidence(
                trigger_record=trigger_record,
                candidate_records=candidate_records,
                current_rules=rule_signal.get("rule_hits") or [],
                allowed_threat_types=taxonomy_store.list_names(),
            )
            decision = self._decision_from_agent(
                normalized=normalized,
                template=template,
                baseline_deviations=baseline_deviations,
                rule_signal=rule_signal,
                neighbor_matches=neighbor_matches or self._neighbor_matches(reviewed_hits),
                agent_result=agent_result,
            )
            if progress_callback:
                progress_callback(
                    "agent.completed",
                    line_number=line_number,
                    analysis_state=decision.analysis_state,
                    threat_type=agent_result.get("threat_type") if isinstance(agent_result, dict) else "",
                    validation_stats=agent_result.get("validation_stats") if isinstance(agent_result, dict) else {},
                )
            if agent_result and decision.analysis_state == "threat":
                validation_stats = agent_result.get("validation_stats") if isinstance(agent_result.get("validation_stats"), dict) else {}
                if str(agent_result.get("pattern_regex") or "").strip() and bool(validation_stats.get("validated")):
                    catalog_change = self._persist_agent_rule_update(
                        session=session,
                        agent_result=agent_result,
                        normalized_fields=normalized_fields,
                        rule_signal=rule_signal,
                    )
                    if progress_callback and catalog_change.get("created_threat_type"):
                        progress_callback(
                            "taxonomy.created",
                            line_number=line_number,
                            threat_type=catalog_change.get("threat_type"),
                        )
                    if progress_callback and catalog_change.get("updated_rule"):
                        progress_callback(
                            "rule.updated",
                            line_number=line_number,
                            threat_type=catalog_change.get("threat_type"),
                            target_field=(catalog_change.get("updated_rule") or {}).get("target_field"),
                        )
                    rule_signal = self.rule_engine.evaluate(normalized_fields, rule_store.list_rules(limit=1000, enabled_only=True))
                    decision.rule_hits = rule_signal.get("rule_hits") or []
                    decision.field_contributions = rule_signal.get("field_contributions") or {}
                    decision.gate_results = rule_signal.get("gate_results") or {}
                    decision.suppressor_results = rule_signal.get("suppressor_results") or {}

        detection_obj = None
        if decision.analysis_state == "threat":
            detection_obj = detection_store.add_detection(self._build_detection(normalized, template, decision))
            self.metrics.detections += 1

        event_obj = event_store.add_event(self._build_event(normalized, normalized_fields, template, decision, detection_obj))
        if agent_result:
            auto_task = self._create_auto_llm_task(
                session=session,
                event_obj=event_obj,
                detection_obj=detection_obj,
                decision=decision,
                agent_result=agent_result,
                current_rule=(rule_signal.get("rule_hits") or [None])[0] or {},
                candidate_records=candidate_records,
                llm_trigger_reason=llm_trigger_reason,
                review_signature=review_signature,
                catalog_change=catalog_change,
                current_file_review_candidates=[],
            )
            if auto_task:
                event_obj.review_task_id = auto_task.id
                event_store.update_event(event_obj)
        if aggregate_vector:
            self._record_log_memory(event_obj, aggregate_vector, decision, normalized_fields, field_vectors, review_signature=review_signature)

        if event_obj.analysis_state == "non-threat":
            updated_stats = self.similarity_engine.update_baseline_stats(baseline_profile.get("stats") or {}, normalized_fields)
            baseline_store.save_stats(
                scope_key=scope_key,
                stats=updated_stats,
                sample_count=int(baseline_profile.get("sample_count") or 0) + 1,
                service_name=normalized.service_name,
                host_name=str(normalized_fields.get("HostName") or "-"),
                daemon=str(normalized_fields.get("Daemon") or "-"),
            )

        if progress_callback:
            progress_callback(
                "event.persisted",
                event_id=event_obj.id,
                line_number=line_number,
                analysis_state=event_obj.analysis_state,
                review_signature=review_signature,
            )
        self.metrics.processed_events += 1
        return {
            "finding": detection_obj,
            "event": event_obj,
            "decision": decision,
            "template": template,
            "review_signature": review_signature,
            "memory": {
                "rule_signal": rule_signal,
                "neighbor_matches": neighbor_matches,
                "baseline_deviations": baseline_deviations,
                "agent_result": agent_result,
                "catalog_change": catalog_change,
                "llm_trigger_reason": llm_trigger_reason,
            },
        }

    def metrics_snapshot(self) -> Dict[str, Any]:
        return {
            "processed_events": self.metrics.processed_events,
            "detections": self.metrics.detections,
            "llm_calls": self.metrics.llm_calls,
            "llm_ratio": self.metrics.llm_ratio(),
            "tracked_patterns": self.log_memory_store.count(),
            "queued_events": 0,
            "embeddings_generated": max(self.metrics.embeddings_generated, self.log_memory_store.count()),
            "template_cache_hits": self.metrics.template_cache_hits,
            "reviewed_memory_items": self.log_memory_store.reviewed_count(),
            "reviewed_log_vectors": self.log_memory_store.count(),
        }

    def adjust_pattern_from_feedback(self, session, detection: Detection, label: str):
        decision = "threat" if label in {"tp", "fn"} else "non-threat"
        trace = self._safe_json_object(detection.decision_trace)
        field_contributions = trace.get("field_contributions") if isinstance(trace.get("field_contributions"), dict) else {}
        if not field_contributions:
            return
        weight_store = FieldWeightStore(session)
        profile = weight_store.load_profile(self.similarity_engine.field_names)
        lr = 0.08
        threat_weights = dict(profile.get("threat_weights") or {})
        safe_weights = dict(profile.get("safe_weights") or {})
        training_counts = dict(profile.get("training_counts") or {})
        for field, value in field_contributions.items():
            contribution = max(float(value or 0.0), 0.01)
            if decision == "threat":
                threat_weights[field] = float(threat_weights.get(field) or 0.0) + (lr * contribution)
                safe_weights[field] = max(float(safe_weights.get(field) or 0.0) - (lr * contribution * 0.4), 0.001)
            else:
                safe_weights[field] = float(safe_weights.get(field) or 0.0) + (lr * contribution)
                threat_weights[field] = max(float(threat_weights.get(field) or 0.0) - (lr * contribution * 0.4), 0.001)
        training_counts["updates"] = int(training_counts.get("updates") or 0) + 1
        training_counts[f"{decision}_updates"] = int(training_counts.get(f"{decision}_updates") or 0) + 1
        weight_store.save_profile(
            field_names=self.similarity_engine.field_names,
            threat_weights=self._normalize_weights(threat_weights),
            safe_weights=self._normalize_weights(safe_weights),
            multipliers=profile.get("multipliers") or {"regex_evidence": 1.0, "reviewed_similarity": 1.0, "anomaly_deviation": 1.0},
            training_counts=training_counts,
        )

    def build_finding_payload(self, detection: Detection) -> Dict[str, Any]:
        trace = self._safe_json_object(detection.decision_trace)
        threat_types = self._coerce_threat_types(trace.get("threat_types"), detection.threat_type)
        return {
            "id": detection.id,
            "threat_type": detection.threat_type or "",
            "threat_types": threat_types,
            "confidence": float(detection.confidence or 0.0),
            "evidence": self._deserialize_evidence(detection.evidence),
            "source_ip": detection.source_ip or "",
            "endpoint": detection.url or "",
            "timestamp": detection.observed_at or detection.created_at.isoformat(),
            "explanation": detection.description or "",
            "recommended_action": detection.mitigation or "",
            "severity": detection.severity,
            "service_name": detection.service_name,
            "template_hash": detection.template_hash,
            "detection_source": detection.source_engine,
            "source_file": detection.source_file,
            "rule_hits": trace.get("rule_hits") or [],
            "field_contributions": trace.get("field_contributions") or {},
            "gate_results": trace.get("gate_results") or {},
            "suppressor_results": trace.get("suppressor_results") or {},
            "neighbor_matches": trace.get("neighbor_matches") or [],
            "review_status": trace.get("review_status") or {},
        }

    def candidate_records_for_review(self, session, template_hash: str, root_event_id: Optional[int] = None, limit: int = 40) -> List[Dict[str, Any]]:
        candidate_ids: List[int] = []
        if root_event_id:
            candidate_ids.append(int(root_event_id))
            root_memory = self.log_memory_store.find_by_event_id(int(root_event_id))
            if root_memory and isinstance(root_memory.get("vector"), list):
                for hit in self.log_memory_store.search(root_memory.get("vector") or [], k=limit):
                    if hit.event_id:
                        candidate_ids.append(hit.event_id)
        if template_hash:
            for item in EventStore(session).list_records_for_template(template_hash, limit=limit):
                if item["event"].id is not None:
                    candidate_ids.append(item["event"].id)
        ordered: List[int] = []
        seen = set()
        for event_id in candidate_ids:
            if not event_id or event_id in seen:
                continue
            seen.add(event_id)
            ordered.append(event_id)
        return EventStore(session).list_records_for_event_ids(ordered[:limit])

    def regex_only_event_view(self, event: Event) -> Dict[str, Any]:
        trace = self._safe_json_object(event.feature_json)
        return trace if isinstance(trace, dict) else {}

    def _combine_signals(
        self,
        *,
        normalized,
        template,
        rule_signal: Dict[str, Any],
        neighbor_matches: List[Dict[str, Any]],
        neighbor_scores: Dict[str, float],
        baseline_deviations: Dict[str, Any],
        anomaly_score: float,
    ) -> ThreatDecision:
        top_rule_score = float(rule_signal.get("top_rule_score") or 0.0)
        safe_rule_signal = float(rule_signal.get("safe_signal") or 0.0)
        top_rule = (rule_signal.get("rule_hits") or [None])[0] or {}
        threat_neighbor = float(neighbor_scores.get("threat") or 0.0)
        safe_neighbor = max(float(neighbor_scores.get("non-threat") or 0.0), float(neighbor_scores.get("not-a-log") or 0.0))
        threat_count = int(neighbor_scores.get("threat_count") or 0)
        safe_count = int(neighbor_scores.get("safe_count") or 0)
        unknown_count = int(neighbor_scores.get("unknown_count") or 0)
        threat_support = float(neighbor_scores.get("threat_support") or 0.0)
        safe_support = float(neighbor_scores.get("safe_support") or 0.0)
        total_support = max(threat_support + safe_support, 0.0001)
        threat_ratio = threat_support / total_support if total_support > 0 else 0.0
        safe_ratio = safe_support / total_support if total_support > 0 else 0.0
        threat_neighbor_signal = min(
            0.99,
            (threat_neighbor * 0.58)
            + ((min(threat_support, 3.0) / 3.0) * 0.24)
            + ((min(threat_count, 6) / 6.0) * 0.18),
        )
        safe_neighbor_signal = min(
            0.99,
            (safe_neighbor * 0.56)
            + ((min(safe_support, 3.0) / 3.0) * 0.26)
            + ((min(safe_count, 6) / 6.0) * 0.18),
        )
        threat_confidence = min(0.99, (top_rule_score * 0.62) + (threat_neighbor_signal * 0.28) + (anomaly_score * 0.10))
        safe_confidence = min(
            0.99,
            (safe_rule_signal * 0.42)
            + (safe_neighbor_signal * 0.46)
            + (0.08 if str(normalized.source_ip or "").strip() in {"", "unknown", "-"} else 0.0)
            + (0.04 if safe_count >= 3 and threat_count == 0 else 0.0),
        )
        margin = threat_confidence - safe_confidence
        threat_type = str(rule_signal.get("top_threat_type") or "")
        direct_regex_threat = bool(
            top_rule
            and float(top_rule.get("score") or 0.0) >= 0.74
            and bool(top_rule.get("gate_pass", True))
            and not bool(top_rule.get("suppressed"))
        )
        strong_neighbor_threat = threat_count >= 2 and threat_ratio >= 0.68 and threat_neighbor_signal >= 0.72
        strong_neighbor_safe = safe_count >= 2 and safe_ratio >= 0.68 and safe_neighbor_signal >= 0.70
        if direct_regex_threat:
            state = "threat"
            threat_confidence = max(threat_confidence, min(0.97, float(top_rule.get("score") or 0.0) + 0.08))
        elif threat_confidence >= 0.78 and margin >= 0.12:
            state = "threat"
        elif strong_neighbor_threat and margin >= -0.04:
            state = "threat"
            threat_confidence = max(threat_confidence, 0.76)
        elif strong_neighbor_safe and top_rule_score < 0.58:
            state = "non-threat"
            threat_type = ""
            safe_confidence = max(safe_confidence, 0.74)
        elif safe_confidence >= 0.72 and threat_confidence < 0.68:
            state = "non-threat"
            threat_type = ""
        else:
            state = "under-analyst-feedback"
        threat_types = self._coerce_threat_types([item.get("threat_type") for item in rule_signal.get("rule_hits") or []], threat_type)
        guidance = get_guidance(threat_type) if threat_type else {"action": "Keep monitoring and compare against similar logs.", "severity": "Low", "explanation": ""}
        reason = self._reason_from_signals(rule_signal, neighbor_matches, baseline_deviations, state)
        return ThreatDecision(
            threat_type=threat_type,
            threat_types=threat_types,
            confidence=round(threat_confidence if state == "threat" else safe_confidence if state == "non-threat" else max(threat_confidence, safe_confidence), 4),
            evidence=[item.get("reason") or item.get("regex") or template.template_text for item in (rule_signal.get("rule_hits") or [])[:3]] or [template.template_text],
            explanation=reason or guidance.get("explanation") or "",
            recommended_action=guidance.get("action") or "Continue analysis.",
            severity=guidance.get("severity") or ("High" if state == "threat" else "Low"),
            detection_source="regex-rule-engine",
            source_ip=normalized.source_ip,
            endpoint=normalized.endpoint,
            timestamp=normalized.timestamp,
            service_name=normalized.service_name,
            template_hash=template.template_hash,
            analysis_state=state,
            needs_analyst_review=state == "under-analyst-feedback",
            anomaly_score=anomaly_score,
            memory_signal={"neighbor_scores": neighbor_scores, "baseline_deviations": baseline_deviations},
            rule_hits=rule_signal.get("rule_hits") or [],
            field_contributions=rule_signal.get("field_contributions") or {},
            gate_results=rule_signal.get("gate_results") or {},
            suppressor_results=rule_signal.get("suppressor_results") or {},
            neighbor_matches=neighbor_matches,
            review_status={
                "status": state,
                "threat_confidence": round(threat_confidence, 4),
                "safe_confidence": round(safe_confidence, 4),
                "margin": round(margin, 4),
                "anomaly_score": round(anomaly_score, 4),
                "threat_neighbor_count": threat_count,
                "safe_neighbor_count": safe_count,
                "unknown_neighbor_count": unknown_count,
                "threat_neighbor_support": round(threat_support, 4),
                "safe_neighbor_support": round(safe_support, 4),
                "direct_regex_threat": direct_regex_threat,
            },
        )

    def _decision_from_agent(
        self,
        *,
        normalized,
        template,
        baseline_deviations: Dict[str, Any],
        rule_signal: Dict[str, Any],
        neighbor_matches: List[Dict[str, Any]],
        agent_result: Optional[Dict[str, Any]],
    ) -> ThreatDecision:
        if not agent_result:
            return self._build_not_a_log_decision(normalized, template)
        state = str(agent_result.get("analysis_state") or "under-analyst-feedback")
        threat_type = str(agent_result.get("threat_type") or "")
        guidance = get_guidance(threat_type) if threat_type else {"action": "Escalate this log family for catalog review.", "severity": "Medium", "explanation": ""}
        return ThreatDecision(
            threat_type=threat_type if state == "threat" else "",
            threat_types=self._coerce_threat_types([threat_type], threat_type if state == "threat" else None),
            confidence=float(agent_result.get("confidence") or 0.0),
            evidence=[str(agent_result.get("pattern_regex") or template.template_text)],
            explanation=str(agent_result.get("explanation") or guidance.get("explanation") or ""),
            recommended_action=guidance.get("action") or "Continue monitoring.",
            severity=guidance.get("severity") or ("High" if state == "threat" else "Low"),
            detection_source="catalog-agent",
            source_ip=normalized.source_ip,
            endpoint=normalized.endpoint,
            timestamp=normalized.timestamp,
            service_name=normalized.service_name,
            template_hash=template.template_hash,
            analysis_state=state,
            needs_analyst_review=False,
            anomaly_score=self._aggregate_anomaly(baseline_deviations),
            memory_signal={"agent_result": agent_result},
            rule_hits=rule_signal.get("rule_hits") or [],
            field_contributions=rule_signal.get("field_contributions") or {},
            gate_results=rule_signal.get("gate_results") or {},
            suppressor_results=rule_signal.get("suppressor_results") or {},
            neighbor_matches=neighbor_matches,
            review_status={
                "status": state,
                "agent_iterations": agent_result.get("agent_iterations") or [],
                "validation_stats": agent_result.get("validation_stats") or {},
                "catalog_update_allowed": bool((agent_result.get("validation_stats") or {}).get("validated")) if isinstance(agent_result.get("validation_stats"), dict) else False,
            },
        )

    def review_signature(self, normalized_fields: Dict[str, Any]) -> str:
        if not isinstance(normalized_fields, dict) or not normalized_fields:
            return ""
        canonical = json.dumps(normalized_fields, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _template_override_applies(self, template_override: Optional[Dict[str, Any]]) -> bool:
        if not isinstance(template_override, dict):
            return False
        label = str(template_override.get("label") or "").strip().lower()
        if label in {"fn", "tp"}:
            return True
        return label == "fp" and not str(template_override.get("exact_pattern") or "").strip()

    def _decision_from_reviewed_memory(
        self,
        *,
        normalized,
        template,
        rule_signal: Dict[str, Any],
        baseline_deviations: Dict[str, Any],
        hits,
        label: str,
    ) -> Optional[ThreatDecision]:
        if not hits:
            return None
        primary = hits[0]
        state = str(primary.analysis_state or "").strip().lower()
        if state not in {"threat", "non-threat", "not-a-log"}:
            return None
        threat_type = primary.threat_type if state == "threat" else ""
        threat_types = self._coerce_threat_types(primary.threat_types, threat_type if state == "threat" else None)
        guidance = get_guidance(threat_type) if threat_type else {
            "action": "Keep this log aligned to the reviewed safe decision unless new analyst evidence appears.",
            "severity": "Low",
            "explanation": "",
        }
        confidence = 0.995 if label == "exact-signature" else min(max(float(primary.score or 0.0), 0.98), 0.995)
        reason = (
            f"Reused analyst-reviewed {state} feedback for the same normalized log signature."
            if label == "exact-signature"
            else f"Reused high-similarity reviewed {state} memory."
        )
        return ThreatDecision(
            threat_type=threat_type,
            threat_types=threat_types,
            confidence=confidence,
            evidence=[primary.exact_pattern or template.template_text],
            explanation=primary.explanation or reason,
            recommended_action=guidance.get("action") or "Continue monitoring.",
            severity=primary.severity or guidance.get("severity") or ("High" if state == "threat" else "Low"),
            detection_source="reviewed-log-memory",
            source_ip=normalized.source_ip,
            endpoint=normalized.endpoint,
            timestamp=normalized.timestamp,
            service_name=normalized.service_name,
            template_hash=template.template_hash,
            analysis_state=state,
            needs_analyst_review=False,
            anomaly_score=self._aggregate_anomaly(baseline_deviations),
            memory_signal={
                "reviewed_source": label,
                "matched_event_id": primary.event_id,
                "matched_review_signature": primary.review_signature,
            },
            rule_hits=rule_signal.get("rule_hits") or [],
            field_contributions=rule_signal.get("field_contributions") or {},
            gate_results=rule_signal.get("gate_results") or {},
            suppressor_results=rule_signal.get("suppressor_results") or {},
            neighbor_matches=self._neighbor_matches(hits),
            review_status={
                "status": state,
                "review_source": label,
                "matched_event_id": primary.event_id,
                "matched_review_signature": primary.review_signature,
            },
        )

    def _decision_from_template_override(
        self,
        *,
        normalized,
        template,
        rule_signal: Dict[str, Any],
        baseline_deviations: Dict[str, Any],
        template_override: Dict[str, Any],
    ) -> Optional[ThreatDecision]:
        label = str(template_override.get("label") or "").strip().lower()
        if label not in {"fn", "tp", "fp"}:
            return None
        if label == "fp" and str(template_override.get("exact_pattern") or "").strip():
            return None
        state = "threat" if label in {"fn", "tp"} else "non-threat"
        threat_type = str(template_override.get("threat_type") or "").strip() if state == "threat" else ""
        threat_types = self._coerce_threat_types([template_override.get("threat_type")], threat_type if state == "threat" else None)
        guidance = get_guidance(threat_type) if threat_type else {
            "action": "Keep monitoring this template in the analyst queue.",
            "severity": "Low",
            "explanation": "",
        }
        summary = str(template_override.get("notes") or "").strip()
        return ThreatDecision(
            threat_type=threat_type,
            threat_types=threat_types,
            confidence=0.97,
            evidence=[str(template_override.get("exact_pattern") or template.template_text)],
            explanation=summary or f"Reused analyst-reviewed {state} decision for this template hash.",
            recommended_action=guidance.get("action") or "Continue monitoring.",
            severity=str(template_override.get("severity") or guidance.get("severity") or ("High" if state == "threat" else "Low")),
            detection_source="analyst-template-override",
            source_ip=normalized.source_ip,
            endpoint=normalized.endpoint,
            timestamp=normalized.timestamp,
            service_name=normalized.service_name,
            template_hash=template.template_hash,
            analysis_state=state,
            needs_analyst_review=False,
            anomaly_score=self._aggregate_anomaly(baseline_deviations),
            memory_signal={"template_override": template_override},
            rule_hits=rule_signal.get("rule_hits") or [],
            field_contributions=rule_signal.get("field_contributions") or {},
            gate_results=rule_signal.get("gate_results") or {},
            suppressor_results=rule_signal.get("suppressor_results") or {},
            neighbor_matches=[
                {
                    "event_id": 0,
                    "analysis_state": state,
                    "threat_type": threat_type,
                    "threat_types": threat_types,
                    "score": 0.97,
                    "source_file": "",
                    "template_hash": template.template_hash,
                }
            ],
            review_status={
                "status": state,
                "review_source": "template-override",
                "exact_pattern": str(template_override.get("exact_pattern") or ""),
            },
        )

    def _decision_from_reviewed_neighbors(
        self,
        *,
        normalized,
        template,
        rule_signal: Dict[str, Any],
        baseline_deviations: Dict[str, Any],
        reviewed_hits,
    ) -> Optional[ThreatDecision]:
        if not reviewed_hits:
            return None
        threat_hits = [hit for hit in reviewed_hits if str(hit.analysis_state or "") == "threat"]
        safe_hits = [hit for hit in reviewed_hits if str(hit.analysis_state or "") in {"non-threat", "not-a-log"}]
        top_threat = max((float(hit.score or 0.0) for hit in threat_hits), default=0.0)
        top_safe = max((float(hit.score or 0.0) for hit in safe_hits), default=0.0)
        if top_threat >= 0.98 and (top_threat - top_safe) >= 0.05:
            selected = sorted(threat_hits, key=lambda item: float(item.score or 0.0), reverse=True)[:3]
            return self._decision_from_reviewed_memory(
                normalized=normalized,
                template=template,
                rule_signal=rule_signal,
                baseline_deviations=baseline_deviations,
                hits=selected,
                label="reviewed-neighbor",
            )
        if top_safe >= 0.98 and (top_safe - top_threat) >= 0.05:
            selected = sorted(safe_hits, key=lambda item: float(item.score or 0.0), reverse=True)[:3]
            return self._decision_from_reviewed_memory(
                normalized=normalized,
                template=template,
                rule_signal=rule_signal,
                baseline_deviations=baseline_deviations,
                hits=selected,
                label="reviewed-neighbor",
            )
        return None

    def _llm_trigger_reason(self, rule_signal: Dict[str, Any], anomaly_score: float, reviewed_hits, log_hits) -> str:
        if not reviewed_hits and not (rule_signal.get("rule_hits") or []) and anomaly_score >= 0.72:
            return "novel-anomalous-log"
        if not reviewed_hits and anomaly_score >= 0.72:
            return "anomalous-reviewed-memory-miss"
        if not reviewed_hits and not log_hits:
            return "low-confidence-no-neighbor-history"
        return "low-confidence-boundary"

    def _safe_int(self, value: Any) -> int:
        try:
            return int(value or 0)
        except Exception:
            return 0

    def _regex_matches(self, pattern: str, value: str) -> bool:
        regex_value = str(pattern or "").strip()
        text = str(value or "").strip()
        if not regex_value or not text:
            return False
        try:
            return bool(re.search(regex_value, text, re.IGNORECASE))
        except re.error:
            return regex_value.lower() in text.lower()

    def _current_file_under_review_candidates(
        self,
        *,
        candidate_records: List[Dict[str, Any]],
        root_run_id: int,
        root_source_file: str,
        pattern_regex: str,
        target_field: str,
    ) -> List[Dict[str, Any]]:
        regex_value = str(pattern_regex or "").strip()
        field_name = str(target_field or "URL").strip() or "URL"
        if not regex_value:
            return []
        output: List[Dict[str, Any]] = []
        for record in candidate_records:
            record_run_id = self._safe_int(record.get("run_id"))
            record_source_file = str(record.get("source_file") or "")
            if root_run_id and record_run_id != root_run_id:
                continue
            if not root_run_id and root_source_file and record_source_file != root_source_file:
                continue
            if str(record.get("analysis_state") or "").strip().lower() != "under-analyst-feedback":
                continue
            normalized_log = record.get("normalized_log") if isinstance(record.get("normalized_log"), dict) else {}
            field_value = str(normalized_log.get(field_name) or "").strip()
            if not self._regex_matches(regex_value, field_value):
                continue
            output.append(
                {
                    "event_id": self._safe_int(record.get("event_id")),
                    "run_id": record_run_id,
                    "source_file": record_source_file,
                    "analysis_state": "under-analyst-feedback",
                    "target_field": field_name,
                    "target_field_value": field_value,
                    "reason": f"Matches the agent-proposed regex on {field_name} and still needs analyst confirmation in the current file.",
                }
            )
        return [item for item in output if item.get("event_id")][:12]

    def _create_auto_llm_task(
        self,
        *,
        session,
        event_obj: Event,
        detection_obj: Optional[Detection],
        decision: ThreatDecision,
        agent_result: Dict[str, Any],
        current_rule: Dict[str, Any],
        candidate_records: List[Dict[str, Any]],
        llm_trigger_reason: str,
        review_signature: str,
        catalog_change: Dict[str, Any],
        current_file_review_candidates: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[AnalystAgentTask]:
        if event_obj.id is None:
            return None
        task_store = AnalystAgentTaskStore(session)
        review_candidates = current_file_review_candidates or []
        if decision.analysis_state == "non-threat" and not review_candidates:
            return None
        status = "completed"
        result_payload = {
            "origin": "auto-llm",
            "root_event_id": event_obj.id,
            "root_detection_id": detection_obj.id if detection_obj and detection_obj.id is not None else None,
            "llm_trigger_reason": llm_trigger_reason,
            "review_signature": review_signature,
            "validation_stats": agent_result.get("validation_stats") or {},
            "catalog_change": catalog_change,
            "current_rule": current_rule or {},
            "updated_rule": catalog_change.get("updated_rule") or {},
            "impacted_logs": self._auto_impacted_logs(
                root_event_id=int(event_obj.id),
                decision=decision,
                agent_result=agent_result,
                candidate_records=candidate_records,
            ),
            "analysis_state": decision.analysis_state,
            "threat_type": str(agent_result.get("threat_type") or event_obj.threat_type or ""),
            "pattern_regex": str(agent_result.get("pattern_regex") or ""),
            "memory_target_field": str(agent_result.get("memory_target_field") or "URL"),
            "explanation": str(agent_result.get("explanation") or decision.explanation or ""),
            "requires_new_threat_type": bool(agent_result.get("requires_new_threat_type")),
            "blocked_for_current_file_review": False,
            "current_file_review_candidates": [],
        }
        task = task_store.add(
            AnalystAgentTask(
                status=status,
                task_type="agent-llm-analysis",
                title=f"Auto LLM analysis for event #{event_obj.id}",
                prompt="The runtime escalated a low-confidence log to LLM analysis and catalog validation.",
                template_hash=event_obj.template_hash,
                threat_type=result_payload["threat_type"] or event_obj.threat_type,
                notes=result_payload["explanation"],
                payload_json=json.dumps(
                    {
                        "origin": "auto-llm",
                        "root_event_id": event_obj.id,
                        "root_detection_id": detection_obj.id if detection_obj and detection_obj.id is not None else None,
                        "candidate_event_ids": [item["event_id"] for item in candidate_records if item.get("event_id")],
                        "llm_trigger_reason": llm_trigger_reason,
                        "review_signature": review_signature,
                        "current_rule": current_rule or {},
                        "current_file_review_candidates": review_candidates,
                    }
                ),
                result_json=json.dumps(result_payload),
            )
        )
        return task

    def _auto_impacted_logs(
        self,
        *,
        root_event_id: int,
        decision: ThreatDecision,
        agent_result: Dict[str, Any],
        candidate_records: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        if decision.analysis_state != "threat":
            return [
                {
                    "event_id": root_event_id,
                    "decision": "classified-root-log",
                    "reason": "The autonomous agent classified the root log without changing the rest of the catalog.",
                }
            ]
        pattern = str(agent_result.get("pattern_regex") or "").strip()
        target_field = str(agent_result.get("memory_target_field") or "URL").strip() or "URL"
        impacted = [
            {
                "event_id": root_event_id,
                "decision": "promoted-root-log",
                "reason": "The trigger log matched the agent-proposed boundary and was promoted as the root threat.",
            }
        ]
        for record in candidate_records:
            event_id = int(record.get("event_id") or 0)
            if not event_id or event_id == root_event_id:
                continue
            normalized_log = record.get("normalized_log") if isinstance(record.get("normalized_log"), dict) else {}
            value = str(normalized_log.get(target_field) or "").strip()
            if not value:
                continue
            try:
                matched = bool(re.search(pattern, value, re.IGNORECASE))
            except re.error:
                matched = pattern.lower() in value.lower()
            if not matched:
                continue
            impacted.append(
                {
                    "event_id": event_id,
                    "decision": "needs-analyst-confirmation",
                    "reason": f"Matched the auto-generated threat boundary on {target_field}; no automatic status change was applied.",
                }
            )
            if len(impacted) >= 24:
                break
        return impacted

    def _persist_agent_rule_update(
        self,
        *,
        session,
        agent_result: Dict[str, Any],
        normalized_fields: Dict[str, Any],
        rule_signal: Dict[str, Any],
        task_id: Optional[int] = None,
        reason: str = "low-confidence-classification",
    ) -> Dict[str, Any]:
        threat_type = str(agent_result.get("threat_type") or "").strip()
        regex_value = str(agent_result.get("pattern_regex") or "").strip()
        target_field = "URL"
        if not threat_type or not regex_value:
            return {"created_threat_type": False, "updated_rule": {}, "current_rule": {}, "threat_type": threat_type}
        taxonomy_store = ThreatTaxonomyStore(session)
        existing_taxonomy = taxonomy_store.get_by_name(threat_type)
        taxonomy = taxonomy_store.resolve_or_create(
            threat_type,
            attack_kind_summary=str(agent_result.get("attack_kind") or threat_type),
            metadata={"source": "catalog-agent", "novel_bootstrap": bool((agent_result.get("validation_stats") or {}).get("novel_bootstrap"))},
        )
        rule_store = ThreatRuleStore(session)
        existing = rule_store.get_for_type(taxonomy.canonical_name if taxonomy else threat_type, enabled_only=False)
        current = existing[0] if existing else None
        rule = rule_store.upsert_rule(
            threat_type=taxonomy.canonical_name if taxonomy else threat_type,
            attack_kind=str(agent_result.get("attack_kind") or threat_type),
            target_field=target_field,
            regex=regex_value,
            flags="IGNORECASE",
            field_weights={target_field: 0.84, "responsecode": 0.12, "SrcIP": 0.04},
            required_conditions=[],
            suppressor_conditions=[],
            status_code_policy={},
            validation_stats=agent_result.get("validation_stats") or {"match_count": 1, "false_match_count": 0},
            enabled=True,
            metadata={
                "source": "catalog-agent",
                "normalized_example": normalized_fields,
                "novel_bootstrap": bool((agent_result.get("validation_stats") or {}).get("novel_bootstrap")),
            },
            changed_by="catalog-agent",
            reason=reason,
        )
        updated_rule = {
            "id": rule.id,
            "threat_type": rule.threat_type,
            "target_field": rule.target_field,
            "regex": rule.regex,
        }
        current_rule = {
            "id": current.id,
            "threat_type": current.threat_type,
            "target_field": current.target_field,
            "regex": current.regex,
        } if current else {}
        AgentChangeLogStore(session).add(
            task_id=task_id,
            change_type="rule-repair" if current else "new-rule",
            threat_type=rule.threat_type,
            rule_id=rule.id,
            old_regex=current.regex if current else None,
            new_regex=rule.regex,
            summary={"validation_stats": agent_result.get("validation_stats") or {}, "field": target_field, "prior_rule_hits": rule_signal.get("rule_hits") or []},
            status="completed",
        )
        return {
            "created_threat_type": existing_taxonomy is None and taxonomy is not None,
            "threat_type": rule.threat_type,
            "current_rule": current_rule,
            "updated_rule": updated_rule,
        }

    def _build_not_a_log_decision(self, normalized, template) -> ThreatDecision:
        return ThreatDecision(
            threat_type="",
            threat_types=[],
            confidence=0.99,
            evidence=[template.template_text],
            explanation="The line did not match either approved log regex and was classified as not-a-log.",
            recommended_action="Ignore or route this line outside the threat-analysis workflow.",
            severity="Low",
            detection_source="regex-parser",
            source_ip=normalized.source_ip,
            endpoint=normalized.endpoint,
            timestamp=normalized.timestamp,
            service_name=normalized.service_name,
            template_hash=template.template_hash,
            analysis_state="not-a-log",
            neighbor_matches=[],
            review_status={"status": "not-a-log"},
        )

    def _build_detection(self, normalized, template, decision: ThreatDecision) -> Detection:
        decoded = normalized.metadata.get("decoded", {}) if isinstance(normalized.metadata, dict) else {}
        trace = {
            "threat_types": decision.threat_types,
            "analysis_state": decision.analysis_state,
            "rule_hits": decision.rule_hits,
            "field_contributions": decision.field_contributions,
            "gate_results": decision.gate_results,
            "suppressor_results": decision.suppressor_results,
            "neighbor_matches": decision.neighbor_matches,
            "review_status": decision.review_status,
        }
        return Detection(
            observed_at=normalized.timestamp,
            source_file=normalized.metadata.get("source_file"),
            run_id=normalized.metadata.get("run_id"),
            line_number=normalized.metadata.get("source_line"),
            threat_type=decision.threat_type,
            severity=decision.severity,
            confidence=decision.confidence,
            title=decision.threat_type or "Threat",
            description=decision.explanation,
            evidence=json.dumps(decision.evidence),
            matched_patterns=json.dumps([item.get("regex") for item in decision.rule_hits[:6]]),
            mitigation=decision.recommended_action,
            source_ip=normalized.source_ip,
            target_ip=str(decoded.get("DstIP") or ""),
            hostname=str(decoded.get("HostName") or ""),
            username=str(decoded.get("UserID") or ""),
            event_type="regex-rule-detection",
            attack_vector=decision.threat_type,
            impact_assessment=f"Threat confidence {decision.confidence}",
            method=normalized.method,
            status=normalized.status_code or None,
            url=normalized.endpoint,
            query=normalized.query_string,
            user_agent=normalized.user_agent,
            raw_payload=json.dumps({"request_line": normalized.request_line, "raw": normalized.raw}),
            decision_trace=json.dumps(trace),
            template_hash=template.template_hash,
            service_name=normalized.service_name,
            source_engine=decision.detection_source,
        )

    def _build_event(self, normalized, normalized_fields: Dict[str, Any], template, decision: ThreatDecision, detection_obj: Optional[Detection]) -> Event:
        trace = {
            "threat_types": decision.threat_types,
            "analysis_state": decision.analysis_state,
            "rule_hits": decision.rule_hits,
            "field_contributions": decision.field_contributions,
            "gate_results": decision.gate_results,
            "suppressor_results": decision.suppressor_results,
            "neighbor_matches": decision.neighbor_matches,
            "review_status": decision.review_status,
        }
        return Event(
            source_file=normalized.metadata.get("source_file"),
            run_id=normalized.metadata.get("run_id"),
            line_number=normalized.metadata.get("source_line"),
            request=normalized.request_line,
            method=normalized.method,
            url=normalized.endpoint,
            query=normalized.query_string,
            status=normalized.status_code or None,
            user_agent=normalized.user_agent,
            raw_payload=json.dumps({"raw": normalized.raw}),
            is_threat=decision.analysis_state == "threat",
            threat_type=decision.threat_type or None,
            detection_id=detection_obj.id if detection_obj else None,
            decision_trace=json.dumps(trace),
            source_ip=normalized.source_ip,
            event_timestamp=normalized.timestamp,
            service_name=normalized.service_name,
            template_hash=template.template_hash,
            review_signature=self.review_signature(normalized_fields),
            feature_json=json.dumps(normalized_fields),
            analysis_state=decision.analysis_state,
            review_task_id=None,
            anomaly_score=decision.anomaly_score,
            analysis_summary=decision.explanation,
        )

    def _record_log_memory(
        self,
        event_obj: Event,
        vector: List[float],
        decision: ThreatDecision,
        normalized_fields: Dict[str, Any],
        field_vectors: Dict[str, List[float]],
        *,
        review_signature: str = "",
    ) -> None:
        if event_obj.id is None or not vector:
            return
        self.log_memory_store.add(
            f"event:{event_obj.id}",
            vector,
            {
                "event_id": event_obj.id,
                "run_id": event_obj.run_id,
                "source_file": event_obj.source_file,
                "analysis_state": event_obj.analysis_state,
                "threat_type": event_obj.threat_type or "",
                "threat_types": decision.threat_types,
                "template_hash": event_obj.template_hash or "",
                "review_signature": review_signature or event_obj.review_signature or "",
                "reviewed": False,
                "severity": decision.severity,
                "source": "log-embedding",
                "explanation": decision.explanation,
                "normalized_log": normalized_fields,
                "field_vectors": field_vectors,
                "rule_hits": decision.rule_hits,
                "feedback_label": "",
                "review_task_id": event_obj.review_task_id,
                "updated_at": event_obj.created_at.isoformat(),
            },
        )

    def _neighbor_matches(self, log_hits) -> List[Dict[str, Any]]:
        output: List[Dict[str, Any]] = []
        for hit in log_hits[:8]:
            output.append(
                {
                    "event_id": hit.event_id,
                    "analysis_state": hit.analysis_state,
                    "threat_type": hit.threat_type,
                    "threat_types": hit.threat_types,
                    "score": round(float(hit.score or 0.0), 4),
                    "source_file": hit.source_file,
                    "template_hash": hit.template_hash,
                }
            )
        return output

    def _neighbor_scores(self, log_hits) -> Dict[str, float]:
        scores = {
            "threat": 0.0,
            "non-threat": 0.0,
            "not-a-log": 0.0,
            "threat_count": 0.0,
            "safe_count": 0.0,
            "unknown_count": 0.0,
            "threat_support": 0.0,
            "safe_support": 0.0,
        }
        for hit in log_hits[:12]:
            state = str(hit.analysis_state or "non-threat")
            value = float(hit.score or 0.0)
            if state == "threat":
                scores["threat"] = max(scores["threat"], value)
                scores["threat_count"] += 1
                scores["threat_support"] += value
            elif state in {"non-threat", "not-a-log"}:
                scores[state] = max(scores[state], value)
                scores["safe_count"] += 1
                scores["safe_support"] += value
            else:
                scores["unknown_count"] += 1
        return scores

    def _aggregate_anomaly(self, baseline_deviations: Dict[str, Any]) -> float:
        fields = baseline_deviations.get("fields") if isinstance(baseline_deviations.get("fields"), dict) else {}
        values = [float(item.get("deviation") or 0.0) for item in fields.values() if isinstance(item, dict)]
        return round(max(values) if values else 0.0, 4)

    def _reason_from_signals(
        self,
        rule_signal: Dict[str, Any],
        neighbor_matches: List[Dict[str, Any]],
        baseline_deviations: Dict[str, Any],
        state: str,
    ) -> str:
        rule_hits = rule_signal.get("rule_hits") or []
        if state == "threat" and rule_hits:
            return str(rule_hits[0].get("reason") or "A catalog rule matched the normalized log with high confidence.")
        if state == "non-threat":
            return "Catalog rules were weak or suppressed, and nearby historical logs looked benign."
        if state == "under-analyst-feedback":
            return "The catalog rules and historical neighbor evidence were too close to decide confidently."
        if state == "not-a-log":
            return "The line did not match an approved log format."
        if neighbor_matches:
            return f"Nearest neighbor evidence: {neighbor_matches[0]}"
        if baseline_deviations.get("fields"):
            return "Baseline deviations suggest abnormal behavior but not enough for a confident classification."
        return "No strong explanation was available."

    def _normalize_weights(self, weights: Dict[str, float]) -> Dict[str, float]:
        cleaned = {key: max(float(value or 0.0), 0.001) for key, value in weights.items()}
        total = sum(cleaned.values()) or 1.0
        return {key: round(value / total, 8) for key, value in cleaned.items()}

    def _merge_threat_types(self, primary: Optional[str], *groups: Any) -> List[str]:
        output: List[str] = []
        seen = set()
        for item in [primary]:
            if not item:
                continue
            key = str(item).strip()
            if key and key not in seen:
                seen.add(key)
                output.append(key)
        for group in groups:
            iterable = group if isinstance(group, list) else [group]
            for item in iterable:
                key = str(item or "").strip()
                if key and key not in seen:
                    seen.add(key)
                    output.append(key)
        return output

    def _coerce_threat_types(self, raw_value: Any, primary: Optional[str] = None) -> List[str]:
        if isinstance(raw_value, list):
            return self._merge_threat_types(primary, raw_value)
        if isinstance(raw_value, str) and raw_value.strip():
            return self._merge_threat_types(primary, [part.strip() for part in raw_value.split(",") if part.strip()])
        return self._merge_threat_types(primary)

    def _deserialize_evidence(self, value: Optional[str]) -> List[str]:
        if not value:
            return []
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                return [str(item) for item in parsed]
        except Exception:
            pass
        return [value]

    def _safe_json_object(self, value: Optional[str]) -> Dict[str, Any]:
        try:
            parsed = json.loads(value or "{}")
        except Exception:
            return {}
        return parsed if isinstance(parsed, dict) else {}
