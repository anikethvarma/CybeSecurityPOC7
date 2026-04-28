from typing import Any, Dict, List

from ..rules import match_rules
from .contracts import FeatureVector, NormalizedLog, TemplateMatch
from .recommendations import get_guidance


class HybridRuleEngine:
    def evaluate(
        self,
        event: NormalizedLog,
        template: TemplateMatch,
        features: FeatureVector,
        memory_summary: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        base_matches = match_rules(
            {
                "url": event.endpoint,
                "request": event.request_line,
                "query": event.query_string,
                "user_agent": event.user_agent,
            }
        )
        results: List[Dict[str, Any]] = []
        for match in base_matches:
            guidance = get_guidance(match["threat_type"])
            results.append(
                {
                    "threat_type": match["threat_type"],
                    "confidence": round(min(0.99, 0.82 + (features.risk_score * 0.18)), 3),
                    "severity": match["severity"],
                    "evidence": [match["evidence"], template.template_text],
                    "rule_id": match["rule_id"],
                    "owasp": match["owasp"],
                    "mitre": match["mitre"],
                    "explanation": guidance["explanation"],
                    "recommended_action": guidance["action"],
                    "source": "rule",
                }
            )

        results.extend(self._heuristic_matches(event, features, memory_summary))
        return self._dedupe(results)

    def _heuristic_matches(
        self,
        event: NormalizedLog,
        features: FeatureVector,
        memory_summary: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        query_burst = memory_summary.get("requests_from_ip", 0)
        auth_failures = memory_summary.get("auth_failures_from_ip", 0)

        if features.signal_tokens["auth_failures"] and (event.status_code in (401, 403) or auth_failures >= 5):
            results.append(self._heuristic("Authentication Failures", features.signal_tokens["auth_failures"], 0.77))
        if features.signal_tokens["broken_auth"] and event.status_code in (200, 302, 303):
            results.append(self._heuristic("Broken Authentication", features.signal_tokens["broken_auth"], 0.8))
        if features.signal_tokens["rate_bypass"] and query_burst >= 20:
            results.append(self._heuristic("Rate Limiting Bypass", features.signal_tokens["rate_bypass"], 0.74))
        if features.signal_tokens["idor"] and event.status_code in (200, 206):
            results.append(self._heuristic("IDOR", features.signal_tokens["idor"], 0.76))
        if features.signal_tokens["open_redirect"] and event.status_code in (301, 302, 307, 308):
            results.append(self._heuristic("Open Redirect", features.signal_tokens["open_redirect"], 0.74))
        if features.signal_tokens["cache_deception"] and event.status_code in (200, 304):
            results.append(self._heuristic("Cache Deception", features.signal_tokens["cache_deception"], 0.7))
        if features.signal_tokens["cache_poisoning"]:
            results.append(self._heuristic("Cache Poisoning", features.signal_tokens["cache_poisoning"], 0.78))
        if features.signal_tokens["clickjacking"]:
            results.append(self._heuristic("Clickjacking", features.signal_tokens["clickjacking"], 0.68))
        if features.signal_tokens["csrf"] and event.method in {"POST", "PUT", "PATCH", "DELETE"}:
            results.append(self._heuristic("CSRF", features.signal_tokens["csrf"], 0.72))
        if features.signal_tokens["scanner"] and query_burst >= 10:
            results.append(self._heuristic("Recon / Scanner Indicators", features.signal_tokens["scanner"], 0.75))
        if not results and features.risk_score >= 0.78 and features.candidate_threats:
            results.append(self._heuristic(features.candidate_threats[0], features.top_signals(), 0.7))

        return results

    def _heuristic(self, threat_type: str, evidence: List[str], confidence: float) -> Dict[str, Any]:
        guidance = get_guidance(threat_type)
        return {
            "threat_type": threat_type,
            "confidence": confidence,
            "severity": guidance["severity"],
            "evidence": evidence[:3],
            "rule_id": "HEURISTIC",
            "owasp": None,
            "mitre": None,
            "explanation": guidance["explanation"],
            "recommended_action": guidance["action"],
            "source": "heuristic",
        }

    def _dedupe(self, results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        deduped: Dict[str, Dict[str, Any]] = {}
        for item in results:
            existing = deduped.get(item["threat_type"])
            if not existing or float(item["confidence"]) > float(existing["confidence"]):
                deduped[item["threat_type"]] = item
        return sorted(deduped.values(), key=lambda item: item["confidence"], reverse=True)
