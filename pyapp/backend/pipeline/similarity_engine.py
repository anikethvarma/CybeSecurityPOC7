import ipaddress
import math
import re
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from .contracts import MemoryHit, NormalizedLog, REGEX_NORMALIZED_FIELDS, SimilarityMatch, TemplateMatch


TEXT_FIELDS = {"URL", "UserAgent", "HTTPReferer", "domain", "HostName", "Daemon", "UserID"}
IP_FIELDS = {"SrcIP", "DstIP"}
CATEGORICAL_FIELDS = {"HTTPMethod", "responsecode"}
NUMERIC_FIELDS = {"RXLen", "TimeTaken"}
TIME_FIELDS = {"SystemTStamp"}
WEIGHT_MULTIPLIERS = ("regex_evidence", "reviewed_similarity", "anomaly_deviation")
VECTOR_DIMS = 96
MAX_REGEX_CANDIDATES = 24


class FastSimilarityEngine:
    field_names = list(REGEX_NORMALIZED_FIELDS)

    def normalize_fields(self, normalized: NormalizedLog) -> Dict[str, Any]:
        payload = normalized.as_similarity_fields()
        if "LogKind" in payload:
            return payload
        return {field: str(payload.get(field) or "-") for field in self.field_names}

    def baseline_scope_key(self, normalized: NormalizedLog, fields: Optional[Dict[str, Any]] = None) -> str:
        payload = fields or self.normalize_fields(normalized)
        if "LogKind" in payload:
            return f"{normalized.service_name or 'unknown'}|not-a-log"
        service = str(normalized.service_name or "unknown").strip() or "unknown"
        host = str(payload.get("HostName") or "-").strip() or "-"
        daemon = str(payload.get("Daemon") or "-").strip() or "-"
        if host != "-" or daemon != "-":
            return f"{service}|{host}|{daemon}"
        return service

    def build_field_vectors(self, fields: Dict[str, Any]) -> Dict[str, List[float]]:
        if "LogKind" in fields:
            return {}
        vectors: Dict[str, List[float]] = {}
        for field in self.field_names:
            value = str(fields.get(field) or "-")
            if field in TEXT_FIELDS or field in CATEGORICAL_FIELDS or field in IP_FIELDS:
                vectors[field] = self._text_embedding(f"{field}:{value}")
        return vectors

    def aggregate_vector(self, field_vectors: Dict[str, List[float]]) -> List[float]:
        if not field_vectors:
            return []
        merged = [0.0 for _ in range(VECTOR_DIMS)]
        for vector in field_vectors.values():
            for index, value in enumerate(vector):
                merged[index] += value
        merged = [value / max(len(field_vectors), 1) for value in merged]
        return self._normalize_vector(merged)

    def evaluate(
        self,
        *,
        normalized: NormalizedLog,
        template: TemplateMatch,
        log_hits: List[MemoryHit],
        pattern_hits: List[SimilarityMatch],
        regex_entries: List[Dict[str, Any]],
        baseline_profile: Dict[str, Any],
        weight_profile: Dict[str, Any],
    ) -> Dict[str, Any]:
        fields = self.normalize_fields(normalized)
        if "LogKind" in fields:
            return {
                "decision": "not-a-log",
                "confidence": 0.99,
                "threat_type": "",
                "threat_types": [],
                "severity": "Low",
                "reason": "The line did not match either approved log regex and is treated as not-a-log.",
                "score_breakdown": {},
                "regex_matches": [],
                "nearest_reviewed_logs": [],
                "baseline_deviations": {},
                "review_status": {
                    "status": "not-a-log",
                    "novelty": 0.0,
                    "ambiguity": 0.0,
                    "margin": 1.0,
                    "round_required": False,
                },
                "aggregate_vector": [],
                "field_vectors": {},
            }

        field_vectors = self.build_field_vectors(fields)
        aggregate_vector = self.aggregate_vector(field_vectors)
        threat_weights = self._normalize_weights(weight_profile.get("threat_weights") or {})
        safe_weights = self._normalize_weights(weight_profile.get("safe_weights") or {})
        multipliers = self._normalize_multipliers(weight_profile.get("multipliers") or {})

        regex_matches = self._regex_matches(fields, regex_entries)
        baseline_deviations = self._baseline_deviations(fields, baseline_profile)
        log_evidence = self._neighbor_evidence(fields, field_vectors, log_hits, threat_weights, safe_weights)
        pattern_evidence = self._pattern_evidence(pattern_hits)

        threat_neighbor_score = max(log_evidence["threat_neighbor_score"], pattern_evidence["threat_pattern_score"])
        safe_neighbor_score = max(log_evidence["safe_neighbor_score"], pattern_evidence["safe_pattern_score"])
        regex_threat_score = self._regex_score(regex_matches, decision="threat")
        regex_safe_score = self._regex_score(regex_matches, decision="non-threat")
        anomaly_score = self._aggregate_anomaly(baseline_deviations)
        novelty_penalty = self._novelty_penalty(log_hits, pattern_hits, baseline_profile)

        threat_score = min(
            0.999,
            (threat_neighbor_score * multipliers["reviewed_similarity"])
            + (regex_threat_score * multipliers["regex_evidence"])
            + (anomaly_score * multipliers["anomaly_deviation"]),
        )
        safe_score = min(
            0.999,
            (safe_neighbor_score * multipliers["reviewed_similarity"])
            + (regex_safe_score * multipliers["regex_evidence"] * 0.85),
        )
        margin = abs(threat_score - safe_score)
        ambiguity_penalty = 0.0
        if regex_threat_score > 0 and regex_safe_score > 0:
            ambiguity_penalty += 0.26
        if threat_neighbor_score > 0.52 and safe_neighbor_score > 0.52:
            ambiguity_penalty += 0.26
        if margin < 0.12:
            ambiguity_penalty += 0.22
        review_score = min(0.999, ambiguity_penalty + novelty_penalty + (0.18 if anomaly_score >= 0.72 and threat_score < 0.8 else 0.0))

        threat_type_scores = self._threat_type_scores(log_hits, pattern_hits, regex_matches)
        ordered_threat_types = [item for item, _ in sorted(threat_type_scores.items(), key=lambda pair: pair[1], reverse=True) if item]
        primary_threat = ordered_threat_types[0] if ordered_threat_types else ""
        top_fields = self._score_breakdown(fields, baseline_deviations, log_evidence, threat_weights, safe_weights)

        if threat_score >= 0.78 and margin >= 0.12:
            decision = "threat"
            confidence = max(threat_score, 0.78)
            severity = self._severity_from_scores(threat_score, anomaly_score, regex_threat_score)
            reason = self._build_reason("threat", regex_matches, log_evidence["nearest_reviewed_logs"], baseline_deviations, primary_threat, template.template_text)
        elif safe_score >= 0.74 and regex_threat_score < 0.32:
            decision = "non-threat"
            confidence = max(safe_score, 0.74)
            severity = "Low"
            primary_threat = ""
            ordered_threat_types = []
            reason = self._build_reason("non-threat", regex_matches, log_evidence["nearest_reviewed_logs"], baseline_deviations, primary_threat, template.template_text)
        else:
            decision = "under-analyst-feedback"
            confidence = 0.0
            severity = "Medium" if anomaly_score < 0.82 else "High"
            reason = self._build_reason("review", regex_matches, log_evidence["nearest_reviewed_logs"], baseline_deviations, primary_threat, template.template_text)

        return {
            "decision": decision,
            "confidence": round(confidence, 4),
            "threat_type": primary_threat,
            "threat_types": ordered_threat_types[:6],
            "severity": severity,
            "reason": reason,
            "score_breakdown": {
                "field_scores": top_fields,
                "component_scores": {
                    "threat_neighbor_score": round(threat_neighbor_score, 4),
                    "safe_neighbor_score": round(safe_neighbor_score, 4),
                    "regex_threat_score": round(regex_threat_score, 4),
                    "regex_safe_score": round(regex_safe_score, 4),
                    "anomaly_score": round(anomaly_score, 4),
                    "review_score": round(review_score, 4),
                    "margin": round(margin, 4),
                },
            },
            "regex_matches": regex_matches[:MAX_REGEX_CANDIDATES],
            "nearest_reviewed_logs": log_evidence["nearest_reviewed_logs"],
            "baseline_deviations": baseline_deviations,
            "review_status": {
                "status": decision,
                "novelty": round(novelty_penalty, 4),
                "ambiguity": round(ambiguity_penalty, 4),
                "margin": round(margin, 4),
                "round_required": decision == "under-analyst-feedback",
            },
            "aggregate_vector": aggregate_vector,
            "field_vectors": field_vectors,
        }

    def update_baseline_stats(self, stats: Dict[str, Any], fields: Dict[str, Any]) -> Dict[str, Any]:
        output = dict(stats or {})
        for field in ("SrcIP", "DstIP", "HTTPMethod", "responsecode"):
            bucket = output.get(field) if isinstance(output.get(field), dict) else {}
            counts = bucket.get("counts") if isinstance(bucket.get("counts"), dict) else {}
            value = str(fields.get(field) or "-")
            counts[value] = int(counts.get(value) or 0) + 1
            bucket["counts"] = dict(sorted(counts.items(), key=lambda pair: pair[1], reverse=True)[:64])
            output[field] = bucket

        for field in ("RXLen", "TimeTaken"):
            bucket = output.get(field) if isinstance(output.get(field), dict) else {}
            value = self._coerce_float(fields.get(field))
            if value is None:
                continue
            count = int(bucket.get("count") or 0) + 1
            total = float(bucket.get("sum") or 0.0) + value
            total_sq = float(bucket.get("sum_sq") or 0.0) + (value * value)
            bucket.update({"count": count, "sum": total, "sum_sq": total_sq, "mean": total / count})
            output[field] = bucket

        hour = self._timestamp_hour(fields.get("SystemTStamp"))
        if hour is not None:
            bucket = output.get("hour_of_day") if isinstance(output.get("hour_of_day"), dict) else {}
            counts = bucket.get("counts") if isinstance(bucket.get("counts"), dict) else {}
            counts[str(hour)] = int(counts.get(str(hour)) or 0) + 1
            bucket["counts"] = counts
            output["hour_of_day"] = bucket
        return output

    def update_weight_profile(
        self,
        *,
        current_profile: Dict[str, Any],
        score_breakdown: Dict[str, Any],
        confirmed_decision: str,
    ) -> Dict[str, Any]:
        threat_weights = {key: float(value) for key, value in (current_profile.get("threat_weights") or {}).items()}
        safe_weights = {key: float(value) for key, value in (current_profile.get("safe_weights") or {}).items()}
        multipliers = {key: float(value) for key, value in (current_profile.get("multipliers") or {}).items()}
        training_counts = dict(current_profile.get("training_counts") or {})
        field_scores = score_breakdown.get("field_scores") if isinstance(score_breakdown, dict) else {}
        learning_rate = 0.08

        for field in self.field_names:
            entry = field_scores.get(field) if isinstance(field_scores.get(field), dict) else {}
            threat_contrib = float(entry.get("threat_contribution") or 0.0)
            safe_contrib = float(entry.get("safe_contribution") or 0.0)
            if confirmed_decision == "threat":
                threat_weights[field] = threat_weights.get(field, 0.0) + (learning_rate * max(threat_contrib, 0.02))
                safe_weights[field] = safe_weights.get(field, 0.0) - (learning_rate * max(safe_contrib, 0.01) * 0.55)
            elif confirmed_decision == "non-threat":
                safe_weights[field] = safe_weights.get(field, 0.0) + (learning_rate * max(safe_contrib, 0.02))
                threat_weights[field] = threat_weights.get(field, 0.0) - (learning_rate * max(threat_contrib, 0.01) * 0.55)

        multipliers["regex_evidence"] = self._clamp(
            multipliers.get("regex_evidence", 1.0) + (0.05 if confirmed_decision == "threat" else -0.02),
            0.4,
            1.8,
        )
        multipliers["reviewed_similarity"] = self._clamp(multipliers.get("reviewed_similarity", 1.0), 0.4, 1.8)
        multipliers["anomaly_deviation"] = self._clamp(
            multipliers.get("anomaly_deviation", 1.0) + (0.03 if confirmed_decision == "threat" else 0.0),
            0.4,
            1.8,
        )

        training_counts["updates"] = int(training_counts.get("updates") or 0) + 1
        training_counts[f"{confirmed_decision}_updates"] = int(training_counts.get(f"{confirmed_decision}_updates") or 0) + 1

        return {
            "threat_weights": self._normalize_weights(threat_weights),
            "safe_weights": self._normalize_weights(safe_weights),
            "multipliers": multipliers,
            "training_counts": training_counts,
        }

    def _neighbor_evidence(
        self,
        fields: Dict[str, Any],
        field_vectors: Dict[str, List[float]],
        log_hits: List[MemoryHit],
        threat_weights: Dict[str, float],
        safe_weights: Dict[str, float],
    ) -> Dict[str, Any]:
        threat_neighbor_score = 0.0
        safe_neighbor_score = 0.0
        nearest_reviewed_logs: List[Dict[str, Any]] = []
        for hit in log_hits[:12]:
            other = hit.normalized_log if isinstance(hit.normalized_log, dict) else {}
            if not other:
                continue
            per_field = self._field_similarity(fields, other, field_vectors, hit.field_vectors if isinstance(hit.field_vectors, dict) else {})
            threat_similarity = sum((threat_weights.get(field, 0.0) * score) for field, score in per_field.items())
            safe_similarity = sum((safe_weights.get(field, 0.0) * score) for field, score in per_field.items())
            similarity = max(threat_similarity, safe_similarity, float(hit.score or 0.0))
            summary = {
                "event_id": hit.event_id,
                "analysis_state": hit.analysis_state,
                "threat_type": hit.threat_type,
                "threat_types": hit.threat_types,
                "score": round(similarity, 4),
                "exact_pattern": hit.exact_pattern,
                "source_file": hit.source_file,
                "reviewed": hit.reviewed,
            }
            nearest_reviewed_logs.append(summary)
            if hit.analysis_state == "threat":
                threat_neighbor_score = max(threat_neighbor_score, similarity)
            elif hit.analysis_state in {"non-threat", "not-a-log"}:
                safe_neighbor_score = max(safe_neighbor_score, similarity)
        nearest_reviewed_logs.sort(key=lambda item: item["score"], reverse=True)
        return {
            "threat_neighbor_score": min(threat_neighbor_score, 0.95),
            "safe_neighbor_score": min(safe_neighbor_score, 0.95),
            "nearest_reviewed_logs": nearest_reviewed_logs[:8],
        }

    def _pattern_evidence(self, pattern_hits: List[SimilarityMatch]) -> Dict[str, float]:
        threat_score = 0.0
        safe_score = 0.0
        for hit in pattern_hits[:6]:
            score = min(float(hit.score or 0.0), 0.95)
            if hit.decision == "threat" or hit.threat_type:
                threat_score = max(threat_score, score * (0.8 + min(hit.analyst_support, 5) * 0.04))
            elif hit.decision in {"non-threat", "not-a-log"}:
                safe_score = max(safe_score, score * (0.8 + min(hit.safe_support, 5) * 0.04))
        return {
            "threat_pattern_score": min(threat_score, 0.95),
            "safe_pattern_score": min(safe_score, 0.95),
        }

    def _regex_matches(self, fields: Dict[str, Any], regex_entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        matches: List[Dict[str, Any]] = []
        for entry in regex_entries[:MAX_REGEX_CANDIDATES]:
            regex_value = str(entry.get("regex") or "").strip()
            target_field = str(entry.get("target_field") or "URL").strip() or "URL"
            target_value = str(fields.get(target_field) or "").strip()
            if not regex_value or not target_value:
                continue
            did_match = False
            try:
                did_match = bool(re.search(regex_value, target_value, re.IGNORECASE))
            except re.error:
                did_match = regex_value.lower() in target_value.lower()
            if not did_match:
                continue
            matches.append(
                {
                    "regex": regex_value,
                    "target_field": target_field,
                    "decision": str(entry.get("decision") or "threat"),
                    "threat_type": str(entry.get("threat_type") or ""),
                    "attack_kind": str(entry.get("attack_kind") or ""),
                    "template_hash": str(entry.get("template_hash") or ""),
                    "match_count": int(entry.get("match_count") or 0),
                    "false_match_count": int(entry.get("false_match_count") or 0),
                    "matched_value": target_value,
                    "reason": str(entry.get("reason") or entry.get("attack_kind") or "Matched regex memory."),
                }
            )
        return matches

    def _regex_score(self, regex_matches: List[Dict[str, Any]], decision: str) -> float:
        filtered = [item for item in regex_matches if str(item.get("decision") or "threat") == decision]
        if not filtered:
            return 0.0
        score = 0.0
        for item in filtered[:4]:
            matches = max(int(item.get("match_count") or 0), 1)
            false_matches = max(int(item.get("false_match_count") or 0), 0)
            precision = matches / max(matches + false_matches, 1)
            score = max(score, min(0.96, 0.54 + (precision * 0.34)))
        return score

    def _baseline_deviations(self, fields: Dict[str, Any], baseline_profile: Dict[str, Any]) -> Dict[str, Any]:
        stats = baseline_profile.get("stats") if isinstance(baseline_profile.get("stats"), dict) else {}
        sample_count = int(baseline_profile.get("sample_count") or 0)
        if sample_count <= 0:
            return {"sample_count": 0, "fields": {}}

        field_scores: Dict[str, Dict[str, Any]] = {}
        for field in ("SrcIP", "DstIP", "HTTPMethod", "responsecode"):
            bucket = stats.get(field) if isinstance(stats.get(field), dict) else {}
            counts = bucket.get("counts") if isinstance(bucket.get("counts"), dict) else {}
            value = str(fields.get(field) or "-")
            seen = int(counts.get(value) or 0)
            if not counts:
                continue
            if field in IP_FIELDS:
                private_bias = self._private_frequency(counts) / max(sum(int(v) for v in counts.values()), 1)
                current_is_private = self._is_private_ip(value)
                deviation = 0.0
                if private_bias >= 0.75 and not current_is_private and value != "-":
                    deviation = 0.88
                elif private_bias <= 0.25 and current_is_private and value != "-":
                    deviation = 0.66
                elif seen == 0 and value != "-":
                    deviation = 0.52
            else:
                deviation = 1.0 - min(seen / max(sum(int(v) for v in counts.values()), 1), 1.0)
            field_scores[field] = {
                "value": value,
                "deviation": round(max(deviation, 0.0), 4),
                "seen_count": seen,
            }

        for field in ("RXLen", "TimeTaken"):
            bucket = stats.get(field) if isinstance(stats.get(field), dict) else {}
            value = self._coerce_float(fields.get(field))
            if value is None or int(bucket.get("count") or 0) < 3:
                continue
            mean = float(bucket.get("mean") or 0.0)
            variance = max((float(bucket.get("sum_sq") or 0.0) / max(int(bucket.get("count") or 1), 1)) - (mean * mean), 0.0)
            std_dev = math.sqrt(variance) or 1.0
            z_score = abs(value - mean) / std_dev
            deviation = min(z_score / 3.0, 1.0)
            field_scores[field] = {
                "value": value,
                "deviation": round(deviation, 4),
                "mean": round(mean, 4),
                "std_dev": round(std_dev, 4),
            }

        hour_bucket = stats.get("hour_of_day") if isinstance(stats.get("hour_of_day"), dict) else {}
        counts = hour_bucket.get("counts") if isinstance(hour_bucket.get("counts"), dict) else {}
        hour = self._timestamp_hour(fields.get("SystemTStamp"))
        if counts and hour is not None:
            seen = int(counts.get(str(hour)) or 0)
            deviation = 1.0 - min(seen / max(sum(int(v) for v in counts.values()), 1), 1.0)
            field_scores["SystemTStamp"] = {
                "value": hour,
                "deviation": round(deviation, 4),
                "seen_count": seen,
            }
        return {"sample_count": sample_count, "fields": field_scores}

    def _aggregate_anomaly(self, baseline_deviations: Dict[str, Any]) -> float:
        fields = baseline_deviations.get("fields") if isinstance(baseline_deviations.get("fields"), dict) else {}
        if not fields:
            return 0.0
        return round(max(float(item.get("deviation") or 0.0) for item in fields.values()), 4)

    def _novelty_penalty(
        self,
        log_hits: List[MemoryHit],
        pattern_hits: List[SimilarityMatch],
        baseline_profile: Dict[str, Any],
    ) -> float:
        if log_hits or pattern_hits:
            return 0.0
        sample_count = int(baseline_profile.get("sample_count") or 0)
        if sample_count < 3:
            return 0.42
        return 0.22

    def _field_similarity(
        self,
        left: Dict[str, Any],
        right: Dict[str, Any],
        left_vectors: Dict[str, List[float]],
        right_vectors: Dict[str, List[float]],
    ) -> Dict[str, float]:
        scores: Dict[str, float] = {}
        for field in self.field_names:
            left_value = str(left.get(field) or "-")
            right_value = str(right.get(field) or "-")
            if field in TEXT_FIELDS or field in CATEGORICAL_FIELDS:
                left_vector = left_vectors.get(field) or self._text_embedding(f"{field}:{left_value}")
                right_vector = right_vectors.get(field) or self._text_embedding(f"{field}:{right_value}")
                exact = 1.0 if left_value == right_value else 0.0
                scores[field] = round((self._cosine(left_vector, right_vector) * 0.7) + (exact * 0.3), 4)
            elif field in IP_FIELDS:
                scores[field] = round(self._ip_similarity(left_value, right_value), 4)
            elif field in NUMERIC_FIELDS:
                scores[field] = round(self._numeric_similarity(left_value, right_value), 4)
            elif field in TIME_FIELDS:
                scores[field] = round(self._hour_similarity(left_value, right_value), 4)
            else:
                scores[field] = 1.0 if left_value == right_value else 0.0
        return scores

    def _score_breakdown(
        self,
        fields: Dict[str, Any],
        baseline_deviations: Dict[str, Any],
        log_evidence: Dict[str, Any],
        threat_weights: Dict[str, float],
        safe_weights: Dict[str, float],
    ) -> Dict[str, Any]:
        field_scores: Dict[str, Any] = {}
        baseline_fields = baseline_deviations.get("fields") if isinstance(baseline_deviations.get("fields"), dict) else {}
        nearest = log_evidence.get("nearest_reviewed_logs") or []
        threat_refs = [item for item in nearest if item.get("analysis_state") == "threat"]
        safe_refs = [item for item in nearest if item.get("analysis_state") in {"non-threat", "not-a-log"}]
        for field in self.field_names:
            baseline_deviation = float((baseline_fields.get(field) or {}).get("deviation") or 0.0)
            threat_contribution = round(float(threat_weights.get(field, 0.0)) + (baseline_deviation if field in {"SrcIP", "DstIP", "SystemTStamp", "RXLen", "TimeTaken"} else 0.0), 4)
            safe_contribution = round(float(safe_weights.get(field, 0.0)) + (0.05 if str(fields.get(field) or "-") == "-" else 0.0), 4)
            field_scores[field] = {
                "value": fields.get(field),
                "threat_contribution": threat_contribution,
                "safe_contribution": safe_contribution,
                "baseline_deviation": round(baseline_deviation, 4),
                "nearest_threat_examples": len(threat_refs),
                "nearest_safe_examples": len(safe_refs),
            }
        return field_scores

    def _threat_type_scores(
        self,
        log_hits: List[MemoryHit],
        pattern_hits: List[SimilarityMatch],
        regex_matches: List[Dict[str, Any]],
    ) -> Dict[str, float]:
        scores: Dict[str, float] = defaultdict(float)
        for item in regex_matches:
            if item.get("decision") != "threat":
                continue
            threat_type = str(item.get("threat_type") or "").strip()
            if threat_type:
                scores[threat_type] += 0.72
        for hit in log_hits:
            if hit.analysis_state != "threat":
                continue
            for value in hit.threat_types or ([hit.threat_type] if hit.threat_type else []):
                if value:
                    scores[str(value)] += min(float(hit.score or 0.0), 1.0)
        for hit in pattern_hits:
            if hit.decision in {"threat", "unknown"} and hit.threat_type:
                scores[hit.threat_type] += min(float(hit.score or 0.0), 1.0)
        return scores

    def _build_reason(
        self,
        decision: str,
        regex_matches: List[Dict[str, Any]],
        nearest_logs: List[Dict[str, Any]],
        baseline_deviations: Dict[str, Any],
        threat_type: str,
        template_text: str,
    ) -> str:
        evidence: List[str] = []
        if decision == "threat":
            if regex_matches:
                evidence.append(f"Matched {len(regex_matches)} stored regex pattern(s)")
            if threat_type:
                evidence.append(f"aligned to {threat_type}")
        elif decision == "non-threat":
            evidence.append("nearest reviewed logs cluster with safe history")
        else:
            evidence.append("the fast-path similarity engine found a boundary case")
        if nearest_logs:
            evidence.append(f"{len(nearest_logs)} nearby reviewed logs contributed")
        fields = baseline_deviations.get("fields") if isinstance(baseline_deviations.get("fields"), dict) else {}
        abnormal = [name for name, payload in fields.items() if float(payload.get("deviation") or 0.0) >= 0.6]
        if abnormal:
            evidence.append(f"baseline deviation in {', '.join(abnormal[:3])}")
        evidence.append(template_text)
        return ". ".join(evidence) + "."

    def _severity_from_scores(self, threat_score: float, anomaly_score: float, regex_score: float) -> str:
        if max(threat_score, anomaly_score, regex_score) >= 0.9:
            return "Critical"
        if max(threat_score, anomaly_score, regex_score) >= 0.8:
            return "High"
        return "Medium"

    def _normalize_weights(self, weights: Dict[str, Any]) -> Dict[str, float]:
        output: Dict[str, float] = {}
        total = 0.0
        for field in self.field_names:
            value = max(float(weights.get(field) or 0.0), 0.02)
            output[field] = value
            total += value
        total = total or 1.0
        return {field: round(value / total, 8) for field, value in output.items()}

    def _normalize_multipliers(self, multipliers: Dict[str, Any]) -> Dict[str, float]:
        output: Dict[str, float] = {}
        for key in WEIGHT_MULTIPLIERS:
            output[key] = self._clamp(float(multipliers.get(key) or 1.0), 0.4, 1.8)
        return output

    def _text_embedding(self, text: str) -> List[float]:
        normalized = self._normalize_text(text)
        if not normalized:
            return [0.0 for _ in range(VECTOR_DIMS)]
        vector = [0.0 for _ in range(VECTOR_DIMS)]
        for token in self._ngrams(normalized):
            index = hash(token) % VECTOR_DIMS
            vector[index] += 1.0
        return self._normalize_vector(vector)

    def _ngrams(self, text: str) -> Iterable[str]:
        base = f" {text} "
        yielded = set()
        for token in re.split(r"[^a-z0-9]+", text):
            token = token.strip()
            if token:
                yielded.add(token)
        for index in range(max(len(base) - 2, 1)):
            yielded.add(base[index : index + 3])
        return yielded

    def _normalize_text(self, text: str) -> str:
        return re.sub(r"\s+", " ", str(text or "").strip().lower())

    def _normalize_vector(self, vector: List[float]) -> List[float]:
        norm = math.sqrt(sum(value * value for value in vector)) or 1.0
        return [value / norm for value in vector]

    def _cosine(self, left: List[float], right: List[float]) -> float:
        if not left or not right:
            return 0.0
        return max(min(sum(a * b for a, b in zip(left, right)), 1.0), 0.0)

    def _ip_similarity(self, left: str, right: str) -> float:
        if left == right:
            return 1.0
        if left == "-" or right == "-":
            return 0.4 if left == right else 0.12
        try:
            left_ip = ipaddress.ip_address(left)
            right_ip = ipaddress.ip_address(right)
        except Exception:
            return 0.0
        if left_ip.version != right_ip.version:
            return 0.0
        if left_ip.version == 4:
            left_octets = str(left_ip).split(".")
            right_octets = str(right_ip).split(".")
            shared = sum(1 for left_part, right_part in zip(left_octets, right_octets) if left_part == right_part)
            if shared >= 3:
                return 0.84
            if shared >= 2:
                return 0.62
            if left_ip.is_private == right_ip.is_private:
                return 0.32
            return 0.08
        if left_ip.is_private == right_ip.is_private:
            return 0.3
        return 0.05

    def _numeric_similarity(self, left: Any, right: Any) -> float:
        left_value = self._coerce_float(left)
        right_value = self._coerce_float(right)
        if left_value is None or right_value is None:
            return 0.4 if str(left or "-") == str(right or "-") else 0.15
        baseline = max(abs(left_value), abs(right_value), 1.0)
        deviation = min(abs(left_value - right_value) / baseline, 1.0)
        return max(0.0, 1.0 - deviation)

    def _hour_similarity(self, left: Any, right: Any) -> float:
        left_hour = self._timestamp_hour(left)
        right_hour = self._timestamp_hour(right)
        if left_hour is None or right_hour is None:
            return 0.3 if str(left or "-") == str(right or "-") else 0.1
        diff = min(abs(left_hour - right_hour), 24 - abs(left_hour - right_hour))
        return max(0.0, 1.0 - (diff / 12.0))

    def _timestamp_hour(self, value: Any) -> Optional[int]:
        text = str(value or "").strip()
        if not text or text == "-":
            return None
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).hour
        except Exception:
            pass
        match = re.search(r"T(\d{2}):\d{2}:\d{2}", text)
        if match:
            return int(match.group(1))
        return None

    def _coerce_float(self, value: Any) -> Optional[float]:
        text = str(value or "").strip()
        if not text or text == "-":
            return None
        try:
            return float(text)
        except Exception:
            return None

    def _private_frequency(self, counts: Dict[str, Any]) -> int:
        total = 0
        for value, count in counts.items():
            if self._is_private_ip(str(value)):
                total += int(count or 0)
        return total

    def _is_private_ip(self, value: str) -> bool:
        try:
            return ipaddress.ip_address(value).is_private
        except Exception:
            return False

    def _clamp(self, value: float, minimum: float, maximum: float) -> float:
        return max(minimum, min(maximum, value))
