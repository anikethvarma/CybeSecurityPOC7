import json
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs

from ..log_parser import decode_raw_log
from ..models import Detection, Event, PatternTemplate
from .contracts import EpisodeHit, FeatureVector, MemoryHit, NormalizedLog, SimilarityMatch, TemplateMatch


@dataclass
class MemoryDecisionSignal:
    decision: str
    score: float
    confidence: float
    threat_type: Optional[str]
    severity: Optional[str]
    support_count: int
    reason: str
    anomaly_score: float = 0.0
    related_event_ids: List[int] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "score": self.score,
            "confidence": self.confidence,
            "threat_type": self.threat_type,
            "severity": self.severity,
            "support_count": self.support_count,
            "reason": self.reason,
            "anomaly_score": self.anomaly_score,
            "related_event_ids": list(self.related_event_ids or []),
        }


class PatternMemoryAgent:
    def regex_only_event_view(self, event: Event) -> Dict[str, Any]:
        raw_log = self._extract_raw_log(event.raw_payload)
        decoded = decode_raw_log(raw_log) if raw_log else {}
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
        if decoded and str(decoded.get("is_structured_log") or "").lower() == "true":
            return {key: str(decoded.get(key) or "-") for key in regex_fields}
        return {
            "LogKind": "not-a-log",
            "raw_preview": (raw_log or "")[:240],
        }

    def memory_payload(self, pattern: Optional[PatternTemplate]) -> Dict[str, Any]:
        if not pattern or not getattr(pattern, "metadata_json", None):
            return {"threat_examples": [], "non_threat_examples": [], "regex_patterns": [], "attack_kinds": [], "threat_types": []}
        try:
            metadata = json.loads(pattern.metadata_json or "{}")
        except Exception:
            metadata = {}
        if not isinstance(metadata, dict):
            return {"threat_examples": [], "non_threat_examples": []}
        memory = metadata.get("analyst_memory")
        if not isinstance(memory, dict):
            return {"threat_examples": [], "non_threat_examples": []}
        return {
            "threat_examples": memory.get("threat_examples") or [],
            "non_threat_examples": memory.get("non_threat_examples") or [],
            "threat_type": memory.get("threat_type"),
            "exact_pattern": memory.get("exact_pattern"),
            "regex_patterns": memory.get("regex_patterns") or [],
            "attack_kinds": memory.get("attack_kinds") or [],
            "threat_types": memory.get("threat_types") or [],
            "analyst": memory.get("analyst"),
            "notes": memory.get("notes"),
            "updated_at": memory.get("updated_at"),
        }

    def reviewed_support_count(self, pattern: Optional[PatternTemplate]) -> int:
        memory = self.memory_payload(pattern)
        return len([item for item in (memory.get("threat_examples") or []) if isinstance(item, dict)])

    def summary(self, pattern: Optional[PatternTemplate]) -> Dict[str, Any]:
        memory = self.memory_payload(pattern)
        threat_examples = [item for item in (memory.get("threat_examples") or []) if isinstance(item, dict)]
        safe_examples = [item for item in (memory.get("non_threat_examples") or []) if isinstance(item, dict)]
        not_log_count = sum(1 for item in safe_examples if str(item.get("decision") or "") == "not-a-log")
        non_threat_count = len(safe_examples) - not_log_count
        missing_counter = Counter()
        field_counter = Counter()
        exact_patterns = set()
        for item in threat_examples + safe_examples:
            for field in item.get("missing_fields") or []:
                missing_counter[str(field)] += 1
            score_breakdown = item.get("score_breakdown") if isinstance(item.get("score_breakdown"), dict) else {}
            field_scores = score_breakdown.get("field_scores") if isinstance(score_breakdown.get("field_scores"), dict) else {}
            for label, payload in field_scores.items():
                contribution = max(
                    float(payload.get("threat_contribution") or 0.0),
                    float(payload.get("safe_contribution") or 0.0),
                ) if isinstance(payload, dict) else 0.0
                if contribution > 0:
                    field_counter[str(label)] += contribution
            if item.get("exact_pattern"):
                exact_patterns.add(str(item.get("exact_pattern")))
        regex_entries = [item for item in (memory.get("regex_patterns") or []) if isinstance(item, dict)]
        regex_patterns = [str(item.get("regex") or "").strip() for item in regex_entries if str(item.get("regex") or "").strip()]
        regex_target_fields = [str(item.get("target_field") or "").strip() for item in regex_entries if str(item.get("target_field") or "").strip()]
        attack_kinds = [str(item).strip() for item in (memory.get("attack_kinds") or []) if str(item).strip()]
        threat_types = [str(item).strip() for item in (memory.get("threat_types") or []) if str(item).strip()]
        return {
            "threat_examples": len(threat_examples),
            "non_threat_examples": max(non_threat_count, 0),
            "not_log_examples": max(not_log_count, 0),
            "analyst_support": len(threat_examples),
            "safe_support": len(safe_examples),
            "exact_patterns": sorted(exact_patterns),
            "regex_patterns": regex_patterns[:10],
            "regex_target_fields": list(dict.fromkeys(regex_target_fields))[:10],
            "attack_kinds": attack_kinds[:10],
            "threat_types": threat_types[:10],
            "common_missing_fields": [field for field, _ in missing_counter.most_common(5)],
            "common_weighted_fields": [field for field, _ in field_counter.most_common(6)],
            "updated_at": memory.get("updated_at"),
            "analyst": memory.get("analyst"),
        }

    def build_event_view(self, event: Event) -> Dict[str, Any]:
        regex_payload = self.regex_only_event_view(event)
        if regex_payload:
            return regex_payload
        raw_log = self._extract_raw_log(event.raw_payload)
        decoded = decode_raw_log(raw_log) if raw_log else {}
        decoded = {key: value for key, value in decoded.items() if key not in {"raw", "raw_log", "message"}}
        query_string = event.query or ""
        query_params = {key: ",".join(values) for key, values in parse_qs(query_string, keep_blank_values=True).items()}
        payload = {
            "timestamp": event.event_timestamp or event.created_at.isoformat(),
            "source_ip": event.source_ip or "",
            "endpoint": event.url or "",
            "method": event.method or "",
            "query_string": query_string,
            "payload": "",
            "status_code": int(event.status or 0),
            "user_agent": event.user_agent or "",
            "service_name": event.service_name or "",
            "request_line": event.request or "",
            "headers": {},
            "query_params": query_params,
        }
        if decoded:
            payload["metadata"] = {"decoded": decoded}
        return payload

    def build_review_examples(
        self,
        records: List[Dict[str, Any]],
        event_decision_map: Dict[int, str],
        threat_type: Optional[str],
        exact_pattern: Optional[str],
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        threat_examples: List[Dict[str, Any]] = []
        safe_examples: List[Dict[str, Any]] = []
        for item in records:
            event = item.get("event")
            detection = item.get("detection")
            if not isinstance(event, Event) or event.id is None:
                continue
            decision = event_decision_map.get(event.id)
            if decision not in {"threat", "non-threat", "not-a-log"}:
                continue
            normalized_view = self.build_event_view(event)
            decision_trace = self._safe_json_object(
                detection.decision_trace if isinstance(detection, Detection) and detection.decision_trace else event.decision_trace
            )
            example = {
                "event_id": event.id,
                "detection_id": detection.id if isinstance(detection, Detection) and detection.id is not None else None,
                "decision": decision,
                "threat_type": threat_type or event.threat_type or (detection.threat_type if isinstance(detection, Detection) else None),
                "exact_pattern": exact_pattern,
                "normalized_log": normalized_view,
                "score_breakdown": decision_trace.get("score_breakdown") if isinstance(decision_trace.get("score_breakdown"), dict) else {},
                "regex_matches": decision_trace.get("regex_matches") if isinstance(decision_trace.get("regex_matches"), list) else [],
                "missing_fields": self._payload_missing_fields(normalized_view),
                "reviewed_at": event.created_at.isoformat(),
            }
            if decision == "threat":
                threat_examples.append(example)
            else:
                safe_examples.append(example)
        return threat_examples, safe_examples

    def build_catalog_example(
        self,
        *,
        signature_id: str,
        decision: str,
        normalized: NormalizedLog,
        features: FeatureVector,
        threat_type: Optional[str],
        exact_pattern: Optional[str],
    ) -> Dict[str, Any]:
        normalized_view = normalized.as_embedding_json()
        return {
            "signature_id": signature_id,
            "decision": decision,
            "threat_type": threat_type,
            "exact_pattern": exact_pattern,
            "normalized_log": normalized_view,
            "score_breakdown": {},
            "regex_matches": [],
            "missing_fields": self._payload_missing_fields(normalized_view),
            "reviewed_at": normalized.timestamp,
        }

    def _regex_memory_signal(
        self,
        memory: Dict[str, Any],
        normalized: NormalizedLog,
        template: TemplateMatch,
    ) -> Optional[Dict[str, Any]]:
        regex_entries = [item for item in (memory.get("regex_patterns") or []) if isinstance(item, dict)]
        if not regex_entries:
            return None
        normalized_payload = normalized.as_embedding_json()
        matched_entries: List[Dict[str, Any]] = []
        for entry in regex_entries:
            regex_value = str(entry.get("regex") or "").strip()
            if not regex_value:
                continue
            target_field = str(entry.get("target_field") or "URL").strip() or "URL"
            target_value = str(normalized_payload.get(target_field) or "").strip()
            if not target_value:
                continue
            try:
                if re.search(regex_value, target_value, re.IGNORECASE):
                    matched_entries.append(entry)
            except re.error:
                if regex_value.lower() in target_value.lower():
                    matched_entries.append(entry)
        if not matched_entries:
            return None

        threat_entries = [item for item in matched_entries if str(item.get("decision") or "threat") == "threat"]
        safe_entries = [item for item in matched_entries if str(item.get("decision") or "") in {"non-threat", "not-a-log"}]
        if threat_entries and safe_entries:
            return MemoryDecisionSignal(
                decision="ambiguous",
                score=0.91,
                confidence=0.0,
                threat_type=str(threat_entries[0].get("threat_type") or memory.get("threat_type") or ""),
                severity="High",
                support_count=len(matched_entries),
                reason="Both threat and safe regex memories matched this normalized log.",
                anomaly_score=0.82,
            ).as_dict()

        chosen = threat_entries[0] if threat_entries else safe_entries[0]
        decision = str(chosen.get("decision") or "threat")
        threat_type = str(
            chosen.get("threat_type")
            or memory.get("threat_type")
            or ((memory.get("threat_types") or [""])[0] if isinstance(memory.get("threat_types"), list) else "")
            or ""
        )
        reason = str(chosen.get("reason") or chosen.get("attack_kind") or "Matched analyst-confirmed regex memory.")
        confidence = min(0.995, 0.90 + min(0.08, len(matched_entries) * 0.02))
        return MemoryDecisionSignal(
            decision=decision,
            score=confidence,
            confidence=confidence,
            threat_type=threat_type if decision == "threat" else None,
            severity="High" if decision == "threat" else "Low",
            support_count=len(matched_entries),
            reason=reason,
            anomaly_score=0.0 if decision != "threat" else 0.10,
        ).as_dict()

    def evaluate(
        self,
        pattern: Optional[PatternTemplate],
        normalized: NormalizedLog,
        features: FeatureVector,
        template: TemplateMatch,
    ) -> Optional[Dict[str, Any]]:
        memory = self.memory_payload(pattern)
        regex_signal = self._regex_memory_signal(memory, normalized, template)
        if regex_signal:
            return regex_signal
        threat_examples = [item for item in (memory.get("threat_examples") or []) if isinstance(item, dict)]
        safe_examples = [item for item in (memory.get("non_threat_examples") or []) if isinstance(item, dict)]
        threat_matches = [{"example": item, "score": self._review_match_score(item, normalized, features, template)} for item in threat_examples]
        safe_matches = [{"example": item, "score": self._review_match_score(item, normalized, features, template)} for item in safe_examples]
        threat_matches = [item for item in threat_matches if item["score"] > 0]
        safe_matches = [item for item in safe_matches if item["score"] > 0]
        threat_matches.sort(key=lambda item: item["score"], reverse=True)
        safe_matches.sort(key=lambda item: item["score"], reverse=True)
        best_threat = threat_matches[0] if threat_matches else None
        best_safe = safe_matches[0] if safe_matches else None

        if best_threat and best_safe and max(best_threat["score"], best_safe["score"]) >= 0.72 and abs(best_threat["score"] - best_safe["score"]) <= 0.08:
            return MemoryDecisionSignal(
                decision="ambiguous",
                score=max(best_threat["score"], best_safe["score"]),
                confidence=0.0,
                threat_type=None,
                severity=None,
                support_count=max(len(threat_examples), len(safe_examples)),
                reason="Pattern memory contains both threat and safe examples that are near matches for this log.",
                anomaly_score=0.76,
            ).as_dict()

        if best_safe and best_safe["score"] >= 0.78 and (not best_threat or best_safe["score"] >= best_threat["score"] + 0.05):
            safe_decision = str(best_safe["example"].get("decision") or "non-threat")
            return MemoryDecisionSignal(
                decision=safe_decision,
                score=best_safe["score"],
                confidence=min(0.98, 0.72 + (best_safe["score"] * 0.22)),
                threat_type=None,
                severity="Low",
                support_count=len(safe_examples),
                reason="Matched analyst-reviewed safe examples, including similar missing-field shape.",
            ).as_dict()

        if best_threat and best_threat["score"] >= 0.72:
            support_count = sum(1 for item in threat_matches if item["score"] >= max(0.68, best_threat["score"] - 0.08))
            confidence = min(0.99, 0.74 + min(0.14, best_threat["score"] * 0.18) + min(0.12, support_count * 0.03))
            threat_type = (
                best_threat["example"].get("threat_type")
                or memory.get("threat_type")
                or (pattern.threat_type if pattern else None)
                or ((memory.get("threat_types") or [None])[0] if isinstance(memory.get("threat_types"), list) else None)
            )
            return MemoryDecisionSignal(
                decision="threat",
                score=best_threat["score"],
                confidence=confidence,
                threat_type=threat_type,
                severity="High",
                support_count=support_count,
                reason="Matched analyst-reviewed threat examples for this pattern.",
            ).as_dict()
        return None

    def initial_assessment(
        self,
        pattern: Optional[PatternTemplate],
        normalized: NormalizedLog,
        features: FeatureVector,
        template: TemplateMatch,
        log_hits: List[MemoryHit],
        pattern_hits: List[SimilarityMatch],
        episode_hits: List[EpisodeHit],
        short_term_summary: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        pattern_signal = self.evaluate(pattern, normalized, features, template)
        if pattern_signal and str(pattern_signal.get("decision") or "") in {"threat", "non-threat", "not-a-log"} and float(pattern_signal.get("confidence") or 0.0) >= 0.90:
            return pattern_signal
        reviewed_hits = [item for item in log_hits if item.reviewed]
        reviewed_signal = self._decision_from_hits(reviewed_hits, features, template) if reviewed_hits else None
        broad_signal = self._decision_from_hits(log_hits, features, template, reviewed_only=False) if log_hits else None
        pattern_vector_signal = self._decision_from_pattern_hits(pattern_hits, features, template)
        episode_signal = self._decision_from_episode_hits(episode_hits, features, template)
        memory_summary = self.summary(pattern)
        anomaly_score = self._anomaly_score(log_hits, pattern_hits, episode_hits, features, short_term_summary or {})

        format_signal = None
        if self._is_not_a_log(normalized, features):
            format_signal = MemoryDecisionSignal(
                decision="not-a-log",
                score=0.97,
                confidence=0.97,
                threat_type=None,
                severity="Low",
                support_count=0,
                reason="The line does not have enough structured log characteristics to be treated as an analyzable security log.",
                anomaly_score=0.0,
            ).as_dict()

        weighted = self._weighted_scores(
            normalized=normalized,
            features=features,
            template=template,
            memory_summary=memory_summary,
            pattern_signal=pattern_signal,
            reviewed_signal=reviewed_signal,
            broad_signal=broad_signal,
            pattern_vector_signal=pattern_vector_signal,
            episode_signal=episode_signal,
            format_signal=format_signal,
        )

        decision = weighted["decision"]
        top_score = float(weighted["top_score"])
        margin = float(weighted["margin"])
        support_count = int(weighted["support_count"])
        proposed_threat = weighted["threat_type"]
        authoritative_threat_type = None
        if isinstance(pattern_signal, dict) and str(pattern_signal.get("decision") or "") == "threat" and pattern_signal.get("threat_type"):
            authoritative_threat_type = str(pattern_signal.get("threat_type"))
        elif pattern and pattern.threat_type:
            authoritative_threat_type = str(pattern.threat_type)
        if decision == "threat" and authoritative_threat_type:
            proposed_threat = authoritative_threat_type
        related_event_ids = weighted["related_event_ids"]
        contributors = weighted["contributors"]
        reason = self._reason_from_contributors(decision, contributors, anomaly_score)

        if decision == "not-a-log" and top_score >= 0.85:
            return MemoryDecisionSignal(
                decision="not-a-log",
                score=round(top_score, 3),
                confidence=min(0.99, round(top_score, 3)),
                threat_type=None,
                severity="Low",
                support_count=support_count,
                reason=reason,
                anomaly_score=0.0,
                related_event_ids=related_event_ids,
            ).as_dict()

        if decision in {"threat", "non-threat"} and top_score >= 0.82 and margin >= 0.12:
            confidence = min(0.99, top_score + min(0.12, support_count * 0.02))
            severity = "High" if decision == "threat" and confidence >= 0.88 else ("Medium" if decision == "threat" else "Low")
            return MemoryDecisionSignal(
                decision=decision,
                score=round(top_score, 3),
                confidence=round(confidence, 3),
                threat_type=proposed_threat if decision == "threat" else None,
                severity=severity,
                support_count=support_count,
                reason=reason,
                anomaly_score=anomaly_score,
                related_event_ids=related_event_ids,
            ).as_dict()

        if any(signal and signal.get("decision") == "ambiguous" for signal in (pattern_signal, reviewed_signal, broad_signal, pattern_vector_signal, episode_signal)):
            return MemoryDecisionSignal(
                decision="under-analyst-feedback",
                score=round(max(top_score, 0.68), 3),
                confidence=0.0,
                threat_type=proposed_threat,
                severity="Medium" if float(features.risk_score or 0.0) < 0.78 else "High",
                support_count=support_count,
                reason="Threat and safe memory remain too close after comparing reviewed logs, patterns, and prior episodes.",
                anomaly_score=max(anomaly_score, 0.74),
                related_event_ids=related_event_ids,
            ).as_dict()

        if anomaly_score >= 0.70 or margin < 0.08:
            return MemoryDecisionSignal(
                decision="under-analyst-feedback",
                score=round(max(top_score, float(features.risk_score or 0.0)), 3),
                confidence=0.0,
                threat_type=proposed_threat,
                severity="Medium" if float(features.risk_score or 0.0) < 0.78 else "High",
                support_count=support_count,
                reason="Memory signals are anomalous or too close together, so this boundary should be reviewed by the analyst-support agent.",
                anomaly_score=max(anomaly_score, 0.72),
                related_event_ids=related_event_ids,
            ).as_dict()

        if decision in {"threat", "non-threat"} and top_score >= 0.70:
            confidence = min(0.94, top_score + min(0.08, support_count * 0.01))
            return MemoryDecisionSignal(
                decision=decision,
                score=round(top_score, 3),
                confidence=round(confidence, 3),
                threat_type=proposed_threat if decision == "threat" else None,
                severity="Medium" if decision == "threat" else "Low",
                support_count=support_count,
                reason=reason,
                anomaly_score=anomaly_score,
                related_event_ids=related_event_ids,
            ).as_dict()

        return {
            "decision": "unknown",
            "score": top_score,
            "confidence": 0.0,
            "threat_type": proposed_threat or (features.candidate_threats[0] if features.candidate_threats else None),
            "severity": None,
            "support_count": support_count,
            "reason": "No strong reviewed boundary was found across reviewed logs, pattern memory, or incident episodes.",
            "anomaly_score": anomaly_score,
            "related_event_ids": related_event_ids,
            "source": "memory-gap",
            "contributors": contributors,
        }

    def _decision_from_hits(
        self,
        hits: List[MemoryHit],
        features: FeatureVector,
        template: TemplateMatch,
        reviewed_only: bool = True,
    ) -> Optional[Dict[str, Any]]:
        if not hits:
            return None
        state_scores: Dict[str, float] = {"threat": 0.0, "non-threat": 0.0, "not-a-log": 0.0}
        state_counts: Dict[str, int] = {"threat": 0, "non-threat": 0, "not-a-log": 0}
        threat_type_scores: Dict[str, float] = {}
        related_event_ids: List[int] = []
        for hit in hits[:10]:
            state = str(hit.analysis_state or "non-threat")
            if state not in state_scores:
                continue
            weight = float(hit.score)
            if hit.reviewed:
                weight += 0.08
            if hit.template_hash and hit.template_hash == template.template_hash:
                weight += 0.05
            state_scores[state] += weight
            state_counts[state] += 1
            if hit.event_id:
                related_event_ids.append(hit.event_id)
            if state == "threat" and hit.threat_type:
                threat_type_scores[hit.threat_type] = threat_type_scores.get(hit.threat_type, 0.0) + weight
        best_state = max(state_scores, key=state_scores.get)
        sorted_states = sorted(state_scores.items(), key=lambda item: item[1], reverse=True)
        top_score = sorted_states[0][1]
        runner_up = sorted_states[1][1] if len(sorted_states) > 1 else 0.0
        if top_score <= 0:
            return None
        if top_score >= 1.45 and abs(top_score - runner_up) <= 0.12:
            return MemoryDecisionSignal(
                decision="ambiguous",
                score=round(top_score, 3),
                confidence=0.0,
                threat_type=max(threat_type_scores, key=threat_type_scores.get) if threat_type_scores else (features.candidate_threats[0] if features.candidate_threats else None),
                severity="Medium",
                support_count=state_counts.get(best_state, 0),
                reason="Nearby log memory contains both threat and safe logs with very similar embeddings.",
                anomaly_score=0.79,
                related_event_ids=sorted(set(related_event_ids))[:12],
            ).as_dict()
        if best_state == "threat":
            threat_type = max(threat_type_scores, key=threat_type_scores.get) if threat_type_scores else (features.candidate_threats[0] if features.candidate_threats else None)
            confidence = min(0.97, 0.70 + min(0.15, top_score * 0.08) + min(0.08, state_counts["threat"] * 0.02))
            return MemoryDecisionSignal(
                decision="threat",
                score=round(top_score, 3),
                confidence=round(confidence, 3),
                threat_type=threat_type,
                severity="High" if confidence >= 0.88 else "Medium",
                support_count=state_counts["threat"],
                reason="Nearest reviewed or historical logs were already classified as threats.",
                related_event_ids=sorted(set(related_event_ids))[:12],
            ).as_dict()
        confidence = min(0.96, 0.66 + min(0.18, top_score * 0.08))
        return MemoryDecisionSignal(
            decision=best_state,
            score=round(top_score, 3),
            confidence=round(confidence, 3),
            threat_type=None,
            severity="Low",
            support_count=state_counts[best_state],
            reason="Nearest historical logs support a safe or irrelevant classification.",
            related_event_ids=sorted(set(related_event_ids))[:12],
        ).as_dict()

    def _decision_from_pattern_hits(
        self,
        hits: List[SimilarityMatch],
        features: FeatureVector,
        template: TemplateMatch,
    ) -> Optional[Dict[str, Any]]:
        if not hits:
            return None
        state_scores: Dict[str, float] = {"threat": 0.0, "non-threat": 0.0, "not-a-log": 0.0}
        threat_type_scores: Dict[str, float] = {}
        support_count = 0
        for hit in hits[:6]:
            decision = str(hit.decision or ("threat" if hit.threat_type else "unknown"))
            if decision not in state_scores:
                continue
            weight = float(hit.score)
            weight += min(0.08, hit.analyst_support * 0.02)
            weight += min(0.05, hit.support_count * 0.01)
            if hit.exact_pattern and self._matches_exact_pattern(None, template, hit.exact_pattern):
                weight += 0.08
            state_scores[decision] += weight
            support_count += max(hit.support_count, 1)
            if decision == "threat" and hit.threat_type:
                threat_type_scores[hit.threat_type] = threat_type_scores.get(hit.threat_type, 0.0) + weight
        top_state = max(state_scores, key=state_scores.get)
        sorted_states = sorted(state_scores.items(), key=lambda item: item[1], reverse=True)
        top_score = sorted_states[0][1]
        runner_up = sorted_states[1][1] if len(sorted_states) > 1 else 0.0
        if top_score <= 0:
            return None
        if abs(top_score - runner_up) <= 0.10 and top_score >= 0.74:
            return MemoryDecisionSignal(
                decision="ambiguous",
                score=round(top_score, 3),
                confidence=0.0,
                threat_type=max(threat_type_scores, key=threat_type_scores.get) if threat_type_scores else (features.candidate_threats[0] if features.candidate_threats else None),
                severity="Medium",
                support_count=support_count,
                reason="Similar stored patterns split across threat and safe memory.",
                anomaly_score=0.73,
            ).as_dict()
        confidence = min(0.94, 0.62 + min(0.16, top_score * 0.10))
        return MemoryDecisionSignal(
            decision=top_state,
            score=round(top_score, 3),
            confidence=round(confidence, 3),
            threat_type=max(threat_type_scores, key=threat_type_scores.get) if threat_type_scores else (features.candidate_threats[0] if features.candidate_threats else None),
            severity="Medium" if top_state == "threat" else "Low",
            support_count=support_count,
            reason="Pattern prototypes contributed to the memory boundary decision.",
        ).as_dict()

    def _decision_from_episode_hits(
        self,
        hits: List[EpisodeHit],
        features: FeatureVector,
        template: TemplateMatch,
    ) -> Optional[Dict[str, Any]]:
        if not hits:
            return None
        state_scores: Dict[str, float] = {"threat": 0.0, "non-threat": 0.0, "not-a-log": 0.0}
        threat_type_scores: Dict[str, float] = {}
        related_event_ids: List[int] = []
        support_count = 0
        for hit in hits[:5]:
            state = str(hit.predominant_state or "non-threat")
            if state not in state_scores:
                continue
            weight = float(hit.score)
            weight += min(0.06, hit.reviewed_count * 0.02)
            weight += 0.04 if hit.template_hash and hit.template_hash == template.template_hash else 0.0
            state_scores[state] += weight
            support_count += max(hit.support_count, 1)
            related_event_ids.extend(hit.related_event_ids[:6])
            if state == "threat" and hit.threat_type:
                threat_type_scores[hit.threat_type] = threat_type_scores.get(hit.threat_type, 0.0) + weight
        top_state = max(state_scores, key=state_scores.get)
        sorted_states = sorted(state_scores.items(), key=lambda item: item[1], reverse=True)
        top_score = sorted_states[0][1]
        runner_up = sorted_states[1][1] if len(sorted_states) > 1 else 0.0
        if top_score <= 0:
            return None
        if abs(top_score - runner_up) <= 0.10 and top_score >= 0.66:
            return MemoryDecisionSignal(
                decision="ambiguous",
                score=round(top_score, 3),
                confidence=0.0,
                threat_type=max(threat_type_scores, key=threat_type_scores.get) if threat_type_scores else (features.candidate_threats[0] if features.candidate_threats else None),
                severity="Medium",
                support_count=support_count,
                reason="Similar incident episodes split across threat and safe outcomes.",
                anomaly_score=0.71,
                related_event_ids=sorted(set(related_event_ids))[:20],
            ).as_dict()
        confidence = min(0.92, 0.60 + min(0.14, top_score * 0.10))
        return MemoryDecisionSignal(
            decision=top_state,
            score=round(top_score, 3),
            confidence=round(confidence, 3),
            threat_type=max(threat_type_scores, key=threat_type_scores.get) if threat_type_scores else (features.candidate_threats[0] if features.candidate_threats else None),
            severity="Medium" if top_state == "threat" else "Low",
            support_count=support_count,
            reason="Related incident episodes provide supporting context for this log.",
            related_event_ids=sorted(set(related_event_ids))[:20],
        ).as_dict()

    def _weighted_scores(
        self,
        *,
        normalized: NormalizedLog,
        features: FeatureVector,
        template: TemplateMatch,
        memory_summary: Dict[str, Any],
        pattern_signal: Optional[Dict[str, Any]],
        reviewed_signal: Optional[Dict[str, Any]],
        broad_signal: Optional[Dict[str, Any]],
        pattern_vector_signal: Optional[Dict[str, Any]],
        episode_signal: Optional[Dict[str, Any]],
        format_signal: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        scores: Dict[str, float] = {"threat": 0.0, "non-threat": 0.0, "not-a-log": 0.0}
        contributors: List[Dict[str, Any]] = []
        threat_type_scores: Dict[str, float] = {}
        related_event_ids: List[int] = []
        support_count = 0

        def apply_signal(signal: Optional[Dict[str, Any]], label: str, weight: float):
            nonlocal support_count
            if not signal:
                return
            decision = str(signal.get("decision") or "unknown")
            if decision not in scores:
                return
            confidence = float(signal.get("confidence") or signal.get("score") or 0.0)
            value = min(1.0, confidence) * weight
            scores[decision] += value
            support_count += int(signal.get("support_count") or 0)
            related_event_ids.extend([int(item) for item in (signal.get("related_event_ids") or []) if str(item).isdigit()])
            if decision == "threat" and signal.get("threat_type"):
                threat_type = str(signal.get("threat_type"))
                threat_type_scores[threat_type] = threat_type_scores.get(threat_type, 0.0) + value
            contributors.append({"source": label, "decision": decision, "value": round(value, 3), "reason": signal.get("reason")})

        apply_signal(pattern_signal, "pattern-review-memory", 0.45)
        apply_signal(reviewed_signal, "reviewed-log-memory", 0.35)
        apply_signal(broad_signal, "historical-log-memory", 0.18)
        apply_signal(pattern_vector_signal, "pattern-prototype-memory", 0.20)
        apply_signal(episode_signal, "incident-episode-memory", 0.15)
        apply_signal(format_signal, "format-sanity", 0.70)

        scores["threat"] += min(0.10, float(features.risk_score or 0.0) * 0.10)
        if features.candidate_threats:
            threat_type_scores[features.candidate_threats[0]] = threat_type_scores.get(features.candidate_threats[0], 0.0) + 0.04

        current_missing = set(self._payload_missing_fields(normalized.as_embedding_json()))
        common_missing = set(memory_summary.get("common_missing_fields") or [])
        if current_missing and common_missing:
            overlap = len(current_missing & common_missing) / max(len(current_missing | common_missing), 1)
            safe_support = max(int(memory_summary.get("safe_support") or 0), 0)
            safe_value = min(0.15, overlap * 0.15 + min(0.05, safe_support * 0.01))
            scores["non-threat"] += safe_value
            contributors.append(
                {
                    "source": "safe-shape-memory",
                    "decision": "non-threat",
                    "value": round(safe_value, 3),
                    "reason": "Missing-field shape overlaps with analyst-reviewed safe examples.",
                }
            )

        for exact_pattern in (memory_summary.get("exact_patterns") or [])[:4]:
            if self._matches_exact_pattern(normalized, template, str(exact_pattern)):
                scores["threat"] += 0.12
                contributors.append(
                    {
                        "source": "exact-pattern-memory",
                        "decision": "threat",
                        "value": 0.12,
                        "reason": f"Matched exact reviewed threat pattern {exact_pattern}.",
                    }
                )
                break

        ordered = sorted(scores.items(), key=lambda item: item[1], reverse=True)
        top_state, top_score = ordered[0]
        runner_up = ordered[1][1] if len(ordered) > 1 else 0.0
        threat_type = max(threat_type_scores, key=threat_type_scores.get) if threat_type_scores else (features.candidate_threats[0] if features.candidate_threats else None)
        return {
            "scores": {key: round(value, 3) for key, value in scores.items()},
            "decision": top_state,
            "top_score": round(top_score, 3),
            "margin": round(top_score - runner_up, 3),
            "support_count": support_count,
            "threat_type": threat_type,
            "contributors": contributors,
            "related_event_ids": sorted(set(related_event_ids))[:20],
        }

    def _reason_from_contributors(self, decision: str, contributors: List[Dict[str, Any]], anomaly_score: float) -> str:
        if not contributors:
            return "No strong reviewed memory support was available."
        top = sorted(contributors, key=lambda item: float(item.get("value") or 0.0), reverse=True)[:3]
        fragments = [str(item.get("reason") or item.get("source")) for item in top if item.get("reason") or item.get("source")]
        if not fragments:
            fragments = [str(item.get("source")) for item in top if item.get("source")]
        base = " ".join(fragments)
        if decision == "threat":
            return f"Threat memory boundary favored this log. {base}".strip()
        if decision == "non-threat":
            return f"Safe memory boundary favored this log. {base}".strip()
        if decision == "not-a-log":
            return f"Format and memory checks indicate this line is not a usable security log. {base}".strip()
        if anomaly_score >= 0.70:
            return f"Memory signals were close or anomalous. {base}".strip()
        return base

    def _anomaly_score(
        self,
        log_hits: List[MemoryHit],
        pattern_hits: List[SimilarityMatch],
        episode_hits: List[EpisodeHit],
        features: FeatureVector,
        short_term_summary: Dict[str, Any],
    ) -> float:
        top_log = log_hits[0].score if log_hits else 0.0
        top_pattern = pattern_hits[0].score if pattern_hits else 0.0
        top_episode = episode_hits[0].score if episode_hits else 0.0
        spread_states = {item.analysis_state for item in log_hits[:6] if item.analysis_state}
        spread_patterns = {item.decision for item in pattern_hits[:4] if item.decision}
        spread_episodes = {item.predominant_state for item in episode_hits[:4] if item.predominant_state}
        burst = float(short_term_summary.get("requests_from_ip") or 0.0)
        anomaly = 0.0
        anomaly += max(0.0, 0.70 - max(top_log, top_pattern, top_episode))
        anomaly += min(0.22, float(features.risk_score or 0.0) * 0.24)
        anomaly += 0.10 if len(spread_states) >= 2 else 0.0
        anomaly += 0.08 if len(spread_patterns) >= 2 else 0.0
        anomaly += 0.06 if len(spread_episodes) >= 2 else 0.0
        anomaly += 0.08 if burst >= 20 else 0.0
        if log_hits and len({item.source_file for item in log_hits[:6] if item.source_file}) >= 3:
            anomaly += 0.06
        if not log_hits and not pattern_hits:
            anomaly += 0.14
        return round(min(1.0, anomaly), 3)

    def _is_not_a_log(self, normalized: NormalizedLog, features: FeatureVector) -> bool:
        return not bool(normalized.is_structured_log)

    def _review_match_score(self, example: Dict[str, Any], normalized: NormalizedLog, features: FeatureVector, template: TemplateMatch) -> float:
        normalized_example = example.get("normalized_log") if isinstance(example.get("normalized_log"), dict) else {}
        feature_example = example.get("feature_vector") if isinstance(example.get("feature_vector"), dict) else {}
        current_payload = normalized.as_embedding_json()
        if normalized_example and current_payload and normalized_example == current_payload:
            return 1.0

        example_signature = self._signature_payload(normalized_example)
        current_signature = self._signature_payload(current_payload)
        exact_pattern = str(example.get("exact_pattern") or "").strip()
        if example_signature and current_signature and example_signature == current_signature:
            return 0.99 if exact_pattern and self._matches_exact_pattern(normalized, template, exact_pattern) else 0.95

        score = 0.0
        if normalized_example.get("HTTPMethod") == current_payload.get("HTTPMethod") or normalized_example.get("method") == current_payload.get("method"):
            score += 0.14
        if normalized_example.get("URL") == current_payload.get("URL") or normalized_example.get("endpoint") == current_payload.get("endpoint"):
            score += 0.22
        if normalized_example.get("responsecode") and normalized_example.get("responsecode") == current_payload.get("responsecode"):
            score += 0.08
        if normalized_example.get("query_string") and normalized_example.get("query_string") == current_payload.get("query_string"):
            score += 0.08

        current_query_keys = set((current_payload.get("query_params") or {}).keys())
        example_query_keys = set((normalized_example.get("query_params") or {}).keys())
        if current_query_keys or example_query_keys:
            overlap = len(current_query_keys & example_query_keys) / max(len(current_query_keys | example_query_keys), 1)
            score += 0.10 * overlap

        current_signal_labels = {label for label, values in features.signal_tokens.items() if values}
        example_signal_tokens = feature_example.get("signal_tokens") if isinstance(feature_example.get("signal_tokens"), dict) else {}
        example_signal_labels = {label for label, values in example_signal_tokens.items() if isinstance(values, list) and values}
        if current_signal_labels or example_signal_labels:
            overlap = len(current_signal_labels & example_signal_labels) / max(len(current_signal_labels | example_signal_labels), 1)
            score += 0.16 * overlap

        current_missing = set(self._payload_missing_fields(current_payload))
        example_missing = set(example.get("missing_fields") or self._payload_missing_fields(normalized_example))
        if current_missing or example_missing:
            overlap = len(current_missing & example_missing) / max(len(current_missing | example_missing), 1)
            score += 0.12 * overlap

        if exact_pattern and self._matches_exact_pattern(normalized, template, exact_pattern):
            score += 0.18

        if str(example.get("decision") or "") == "not-a-log" and self._is_not_a_log(normalized, features):
            score += 0.12
        return round(min(score, 1.0), 3)

    def _signature_payload(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(payload, dict) or not payload:
            return {}
        if any(key in payload for key in ("HostName", "Daemon", "URL", "HTTPMethod")):
            signature = {
                "HTTPMethod": payload.get("HTTPMethod"),
                "URL": payload.get("URL"),
                "responsecode": payload.get("responsecode"),
                "HTTPReferer": payload.get("HTTPReferer"),
                "UserAgent": payload.get("UserAgent"),
            }
        else:
            signature = {
                "method": payload.get("method"),
                "endpoint": payload.get("endpoint"),
                "query_string": payload.get("query_string"),
                "status_code": payload.get("status_code"),
                "user_agent": payload.get("user_agent"),
            }
        return {key: value for key, value in signature.items() if value not in {None, "", "None"}}

    def _payload_missing_fields(self, payload: Dict[str, Any]) -> List[str]:
        missing: List[str] = []
        regex_keys = ("domain", "HTTPReferer", "UserAgent", "UserID", "TimeTaken", "DstIP")
        if any(key in payload for key in ("HostName", "Daemon", "URL", "HTTPMethod")):
            for key in regex_keys:
                if not str(payload.get(key) or "").strip():
                    missing.append(key)
            return sorted(missing)

        for key in ("query_string", "payload", "user_agent", "request_line"):
            if not str(payload.get(key) or "").strip():
                missing.append(key)
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        decoded = metadata.get("decoded") if isinstance(metadata.get("decoded"), dict) else {}
        for key in ("domain", "referer", "user_id", "duration", "destination_ip"):
            if not str(decoded.get(key) or "").strip():
                missing.append(key)
        return sorted(missing)

    def _matches_exact_pattern(self, normalized: Optional[NormalizedLog], template: TemplateMatch, exact_pattern: str) -> bool:
        pattern_text = str(exact_pattern or "").strip()
        if not pattern_text:
            return False
        parts = [template.template_text or ""]
        if normalized is not None:
            payload = normalized.as_embedding_json()
            parts.extend(
                [
                    normalized.raw or "",
                    normalized.request_line or "",
                    normalized.endpoint or "",
                    normalized.query_string or "",
                    normalized.payload or "",
                    json.dumps(payload, separators=(",", ":"), sort_keys=True),
                ]
            )
        haystack = " ".join(parts)
        try:
            return bool(re.search(pattern_text, haystack, re.IGNORECASE))
        except re.error:
            return pattern_text.lower() in haystack.lower()

    def _safe_feature_summary(self, payload: Optional[str]) -> Dict[str, Any]:
        try:
            data = json.loads(payload or "{}")
        except Exception:
            data = {}
        return data if isinstance(data, dict) else {}

    def _extract_raw_log(self, payload: Optional[str]) -> Optional[str]:
        if not payload:
            return None
        try:
            parsed = json.loads(payload or "{}")
        except Exception:
            return payload
        if isinstance(parsed, dict):
            if parsed.get("raw"):
                return str(parsed.get("raw"))
            if parsed.get("request_line"):
                return str(parsed.get("request_line"))
        return payload
