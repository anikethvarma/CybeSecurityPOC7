import ipaddress
import json
import re
from typing import Any, Dict, List, Optional, Tuple

try:
    import regex as advanced_regex  # type: ignore
except Exception:  # pragma: no cover
    advanced_regex = None

from .contracts import REGEX_NORMALIZED_FIELDS


DEFAULT_FIELD_WEIGHTS = {
    "URL": 0.62,
    "UserAgent": 0.24,
    "HTTPReferer": 0.18,
    "SrcIP": 0.14,
    "DstIP": 0.10,
    "responsecode": 0.14,
    "HTTPMethod": 0.08,
    "HostName": 0.06,
    "Daemon": 0.06,
    "UserID": 0.05,
    "domain": 0.08,
    "RXLen": 0.04,
    "TimeTaken": 0.04,
    "SystemTStamp": 0.04,
}


class ThreatRuleEngine:
    field_names = list(REGEX_NORMALIZED_FIELDS)

    def evaluate(self, fields: Dict[str, Any], rules: List[Any]) -> Dict[str, Any]:
        if not fields or "LogKind" in fields:
            return {
                "top_threat_type": "",
                "top_rule_score": 0.0,
                "safe_signal": 0.92,
                "rule_hits": [],
                "field_contributions": {},
                "gate_results": {},
                "suppressor_results": {},
            }

        rule_hits: List[Dict[str, Any]] = []
        aggregated_field_contributions: Dict[str, float] = {field: 0.0 for field in self.field_names}
        gate_results: Dict[str, List[Dict[str, Any]]] = {}
        suppressor_results: Dict[str, List[Dict[str, Any]]] = {}
        top_threat_type = ""
        top_rule_score = 0.0
        safe_signal = 0.0

        for rule in rules:
            evaluation = self._evaluate_rule(fields, rule)
            rule_hits.append(evaluation)
            gate_results[str(rule.threat_type)] = evaluation.get("gate_results") or []
            suppressor_results[str(rule.threat_type)] = evaluation.get("suppressor_results") or []
            if evaluation["score"] > top_rule_score:
                top_rule_score = float(evaluation["score"])
                top_threat_type = str(evaluation.get("threat_type") or "")
            if evaluation.get("suppressed"):
                safe_signal = max(safe_signal, min(0.92, 0.34 + float(evaluation.get("suppression_strength") or 0.0)))
            for field, value in (evaluation.get("field_contributions") or {}).items():
                aggregated_field_contributions[field] = max(float(aggregated_field_contributions.get(field) or 0.0), float(value or 0.0))

        rule_hits.sort(key=lambda item: (float(item.get("score") or 0.0), float(item.get("regex_score") or 0.0)), reverse=True)
        return {
            "top_threat_type": top_threat_type,
            "top_rule_score": round(top_rule_score, 4),
            "safe_signal": round(safe_signal, 4),
            "rule_hits": rule_hits[:8],
            "field_contributions": {key: round(value, 4) for key, value in aggregated_field_contributions.items() if value > 0},
            "gate_results": gate_results,
            "suppressor_results": suppressor_results,
        }

    def _evaluate_rule(self, fields: Dict[str, Any], rule: Any) -> Dict[str, Any]:
        runtime_target_field = "URL"
        declared_target_field = str(getattr(rule, "target_field", "") or "URL")
        target_value = str(fields.get(runtime_target_field) or "-")
        weights = self._parse_json(getattr(rule, "field_weights_json", None), {})
        if not isinstance(weights, dict):
            weights = {}
        merged_weights = dict(DEFAULT_FIELD_WEIGHTS)
        for key, value in weights.items():
            try:
                merged_weights[str(key)] = float(value)
            except Exception:
                continue

        required_conditions = self._parse_json(getattr(rule, "required_conditions_json", None), [])
        suppressor_conditions = self._parse_json(getattr(rule, "suppressor_conditions_json", None), [])
        status_policy = self._parse_json(getattr(rule, "status_code_policy_json", None), {})
        validation_stats = self._parse_json(getattr(rule, "validation_stats_json", None), {})

        regex_score, regex_matched, matched_value = self._regex_score(
            regex_value=str(getattr(rule, "regex", "") or ""),
            target_value=target_value,
            flags=str(getattr(rule, "flags", "") or ""),
            stats=validation_stats,
        )
        gate_results, gates_pass = self._evaluate_conditions(fields, required_conditions)
        suppressor_results, suppressor_hits = self._evaluate_conditions(fields, suppressor_conditions, default_pass=False)
        status_score, status_detail = self._status_score(str(fields.get("responsecode") or "-"), status_policy)

        field_contributions: Dict[str, float] = {}
        if regex_matched:
            field_contributions[runtime_target_field] = round(regex_score * float(merged_weights.get(runtime_target_field, 0.3)), 4)
        for result in gate_results:
            if result.get("passed"):
                field = str(result.get("field") or "")
                field_contributions[field] = round(
                    max(field_contributions.get(field, 0.0), 0.08 + float(merged_weights.get(field, 0.06)) * 0.55),
                    4,
                )

        suppression_strength = 0.0
        for result in suppressor_results:
            if result.get("passed"):
                field = str(result.get("field") or "")
                contribution = 0.14 + float(merged_weights.get(field, 0.06)) * 0.8
                suppression_strength = max(suppression_strength, contribution)
                field_contributions[field] = round(max(field_contributions.get(field, 0.0), contribution), 4)

        score = 0.0
        if regex_matched:
            score += regex_score
        if gates_pass and gate_results:
            score += min(sum(float(field_contributions.get(str(item.get("field") or ""), 0.0)) for item in gate_results if item.get("passed")), 0.28)
        score += status_score
        if suppressor_hits:
            score -= min(0.62, suppression_strength)
        if not gates_pass and gate_results:
            score *= 0.25
        score = max(0.0, min(score, 0.99))

        return {
            "rule_id": getattr(rule, "id", None),
            "threat_type": str(getattr(rule, "threat_type", "") or ""),
            "attack_kind": str(getattr(rule, "attack_kind", "") or getattr(rule, "threat_type", "") or ""),
            "target_field": runtime_target_field,
            "declared_target_field": declared_target_field,
            "regex": str(getattr(rule, "regex", "") or ""),
            "matched_value": matched_value,
            "score": round(score, 4),
            "regex_score": round(regex_score, 4),
            "gate_pass": bool(gates_pass),
            "suppressed": bool(suppressor_hits),
            "suppression_strength": round(suppression_strength, 4),
            "field_contributions": field_contributions,
            "gate_results": gate_results,
            "suppressor_results": suppressor_results,
            "status_detail": status_detail,
            "reason": self._reason_text(
                threat_type=str(getattr(rule, "threat_type", "") or ""),
                regex_matched=regex_matched,
                gates_pass=gates_pass,
                suppressor_hits=suppressor_hits,
                target_field=runtime_target_field,
                target_value=matched_value or target_value,
            ),
        }

    def _evaluate_conditions(
        self,
        fields: Dict[str, Any],
        conditions: Any,
        default_pass: bool = True,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        if not isinstance(conditions, list) or not conditions:
            return [], default_pass
        results: List[Dict[str, Any]] = []
        passed_all = True
        for condition in conditions:
            if not isinstance(condition, dict):
                continue
            field = str(condition.get("field") or "")
            operator = str(condition.get("operator") or "eq")
            expected = condition.get("value")
            actual = str(fields.get(field) or "-")
            passed = self._match_condition(actual, operator, expected)
            results.append(
                {
                    "field": field,
                    "operator": operator,
                    "expected": expected,
                    "actual": actual,
                    "passed": bool(passed),
                }
            )
            if not passed:
                passed_all = False
        return results, passed_all

    def _match_condition(self, actual: str, operator: str, expected: Any) -> bool:
        op = operator.strip().lower()
        if op == "eq":
            return actual == str(expected or "-")
        if op == "ne":
            return actual != str(expected or "-")
        if op == "missing":
            return actual.strip() in {"", "-"}
        if op == "present":
            return actual.strip() not in {"", "-"}
        if op == "contains":
            return str(expected or "").lower() in actual.lower()
        if op == "regex":
            return self._regex_match(str(expected or ""), actual, "")
        if op == "in":
            values = expected if isinstance(expected, list) else [expected]
            lowered = {str(item or "").strip().lower() for item in values}
            return actual.strip().lower() in lowered
        if op == "status_class":
            expected_class = str(expected or "").strip().lower()
            actual_class = self._status_class(actual)
            return actual_class == expected_class
        if op == "cidr_private":
            return self._is_private(actual)
        if op == "cidr_public":
            return actual.strip() not in {"", "-"} and not self._is_private(actual)
        return False

    def _status_score(self, response_code: str, policy: Any) -> Tuple[float, Dict[str, Any]]:
        if not isinstance(policy, dict):
            return 0.0, {}
        status_class = self._status_class(response_code)
        allow = {str(item).lower() for item in (policy.get("allow") or [])}
        suppress = {str(item).lower() for item in (policy.get("suppress") or [])}
        boost = policy.get("boost") if isinstance(policy.get("boost"), dict) else {}
        score = 0.0
        if status_class and status_class in allow:
            score += 0.08 + float(boost.get(status_class, 0.0) or 0.0)
        if status_class and status_class in suppress:
            score -= 0.16 + float(boost.get(status_class, 0.0) or 0.0)
        return round(score, 4), {"responsecode": response_code, "status_class": status_class, "policy": policy}

    def _regex_score(self, regex_value: str, target_value: str, flags: str, stats: Dict[str, Any]) -> Tuple[float, bool, str]:
        if not regex_value or not target_value or target_value == "-":
            return 0.0, False, ""
        matched = self._regex_match(regex_value, target_value, flags)
        if not matched:
            return 0.0, False, ""
        match_count = max(int(stats.get("match_count") or 0), 1)
        false_match_count = max(int(stats.get("false_match_count") or 0), 0)
        precision = match_count / max(match_count + false_match_count, 1)
        return min(0.78, 0.42 + (precision * 0.34)), True, target_value

    def _regex_match(self, regex_value: str, target_value: str, flags: str) -> bool:
        flag_bits = 0
        flag_text = str(flags or "").upper()
        if "IGNORECASE" in flag_text or "(?I)" in regex_value.upper():
            flag_bits |= re.IGNORECASE
        engine = advanced_regex if advanced_regex is not None else re
        try:
            return bool(engine.search(regex_value, target_value, flag_bits))
        except Exception:
            return regex_value.lower() in target_value.lower()

    def _status_class(self, value: str) -> str:
        code = str(value or "").strip()
        if len(code) == 3 and code.isdigit():
            return f"{code[0]}xx"
        return ""

    def _is_private(self, value: str) -> bool:
        try:
            return ipaddress.ip_address(value).is_private
        except Exception:
            return False

    def _parse_json(self, value: Optional[str], default: Any) -> Any:
        try:
            parsed = json.loads(value or "null")
        except Exception:
            return default
        return parsed if parsed is not None else default

    def _reason_text(
        self,
        *,
        threat_type: str,
        regex_matched: bool,
        gates_pass: bool,
        suppressor_hits: bool,
        target_field: str,
        target_value: str,
    ) -> str:
        parts = []
        if regex_matched:
            parts.append(f"Matched {threat_type} regex in {target_field}.")
        else:
            parts.append(f"No {threat_type} regex match was found.")
        if gates_pass:
            parts.append("Required gates passed.")
        if suppressor_hits:
            parts.append("A suppressor condition reduced confidence.")
        if target_value and target_value != "-":
            parts.append(f"Observed value: {target_value[:160]}")
        return " ".join(parts).strip()
