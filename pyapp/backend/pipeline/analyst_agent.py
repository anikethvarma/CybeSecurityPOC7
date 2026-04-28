import json
import re
from typing import Any, Dict, List, Optional

import httpx

from .recommendations import get_guidance
from ..runtime_settings import get_effective_settings
from ..settings import settings


def _extract_json_blob(text: str) -> Optional[Dict[str, Any]]:
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except Exception:
            return None
    return None


class CyberAnalystAgent:
    def __init__(self, timeout_s: int = settings.llm_timeout_s):
        self.timeout_s = timeout_s

    def classify_low_confidence(
        self,
        *,
        trigger_record: Dict[str, Any],
        candidate_records: List[Dict[str, Any]],
        current_rules: List[Dict[str, Any]],
        allowed_threat_types: List[str],
        max_rounds: int = 3,
    ) -> Dict[str, Any]:
        normalized_log = trigger_record.get("normalized_log") if isinstance(trigger_record.get("normalized_log"), dict) else {}
        heuristic_regex = self._candidate_regex(json.dumps(normalized_log, separators=(",", ":"), sort_keys=True))
        target_field = self._choose_target_field(candidate_records or [trigger_record], "", normalized_log.get("URL") or heuristic_regex)
        safe_neighbor_count = sum(
            1
            for item in candidate_records
            if str(item.get("analysis_state") or "").strip().lower() in {"non-threat", "not-a-log"}
        )
        threat_neighbor_count = sum(1 for item in candidate_records if str(item.get("analysis_state") or "").strip().lower() == "threat")
        safe_neighbor_hint = min(
            0.94,
            0.58 + (min(safe_neighbor_count, 6) * 0.05) + (0.05 if threat_neighbor_count == 0 and safe_neighbor_count else 0.0),
        )
        best = {
            "analysis_state": "under-analyst-feedback",
            "confidence": 0.0,
            "threat_type": trigger_record.get("threat_type") or "",
            "attack_kind": trigger_record.get("threat_type") or "",
            "pattern_regex": heuristic_regex,
            "memory_target_field": target_field,
            "explanation": "The runtime scorer found a low-confidence boundary and requested agent classification.",
            "validation_stats": self._validate_regex_candidate(
                heuristic_regex,
                target_field,
                candidate_records,
                [],
                trigger_record=trigger_record,
            ),
            "agent_iterations": [],
        }
        previous_regex = ""
        for round_index in range(1, max_rounds + 1):
            proposal = self._llm_low_confidence(
                trigger_record=trigger_record,
                candidate_records=candidate_records,
                current_rules=current_rules,
                allowed_threat_types=allowed_threat_types,
                previous_regex=previous_regex,
                round_index=round_index,
                prior_validation=best.get("validation_stats") if isinstance(best.get("validation_stats"), dict) else {},
            ) or {}
            proposed_state = str(proposal.get("analysis_state") or "").strip().lower()
            proposed_regex = str(proposal.get("pattern_regex") or best.get("pattern_regex") or "")
            proposed_field = str(proposal.get("memory_target_field") or best.get("memory_target_field") or "URL")
            validation = self._validate_regex_candidate(
                proposed_regex,
                proposed_field,
                candidate_records,
                [{"event_id": item.get("event_id"), "decision": item.get("analysis_state") or "needs-analyst-review"} for item in candidate_records],
                trigger_record=trigger_record,
            )
            iteration = {
                "round": round_index,
                "analysis_state": proposed_state or "under-analyst-feedback",
                "pattern_regex": proposed_regex,
                "memory_target_field": proposed_field,
                "threat_type": str(proposal.get("threat_type") or proposal.get("threat_types", [""])[0] or best.get("threat_type") or ""),
                "attack_kind": str(proposal.get("attack_kind") or proposal.get("attack_kinds", [""])[0] or best.get("attack_kind") or ""),
                "validation_stats": validation,
            }
            best["agent_iterations"].append(iteration)
            if proposed_state in {"non-threat", "not-a-log"}:
                non_threat_confidence = max(float(proposal.get("confidence") or 0.0), safe_neighbor_hint if safe_neighbor_count else 0.0)
                if non_threat_confidence >= 0.70:
                    best.update(
                        {
                            "analysis_state": proposed_state,
                            "confidence": min(0.94, non_threat_confidence),
                            "threat_type": "",
                            "attack_kind": "",
                            "pattern_regex": "",
                            "memory_target_field": proposed_field,
                            "explanation": str(
                                proposal.get("explanation")
                                or "The agent classified this low-confidence log as non-threatening after comparing it to nearby non-threat history."
                            ),
                            "validation_stats": {
                                "validated": True,
                                "classification_mode": "llm-safe-classification",
                                "target_field": proposed_field,
                                "regex": "",
                                "threat_matches": 0,
                                "safe_matches": safe_neighbor_count,
                                "precision": round(non_threat_confidence, 4),
                                "root_match": False,
                                "novel_bootstrap": False,
                                "ambiguous_event_ids": [],
                            },
                        }
                    )
                    break
            elif validation.get("validated"):
                best.update(
                    {
                        "analysis_state": "threat",
                        "confidence": min(0.97, 0.72 + float(validation.get("precision") or 0.0) * 0.25),
                        "threat_type": iteration["threat_type"] or best.get("threat_type") or "",
                        "attack_kind": iteration["attack_kind"] or iteration["threat_type"] or best.get("attack_kind") or "",
                        "pattern_regex": proposed_regex,
                        "memory_target_field": proposed_field,
                        "explanation": str(proposal.get("explanation") or proposal.get("summary") or "Agent classified the log using a locally validated regex boundary."),
                        "validation_stats": validation,
                    }
                )
                break
            if round_index == max_rounds:
                if safe_neighbor_count > threat_neighbor_count and safe_neighbor_hint >= 0.72:
                    best.update(
                        {
                            "analysis_state": "non-threat",
                            "confidence": round(safe_neighbor_hint, 4),
                            "threat_type": "",
                            "attack_kind": "",
                            "pattern_regex": "",
                            "memory_target_field": proposed_field,
                            "explanation": str(
                                proposal.get("explanation")
                                or "The agent resolved the low-confidence log as non-threatening because nearby safe history outweighed threat evidence."
                            ),
                            "validation_stats": {
                                "validated": True,
                                "classification_mode": "safe-neighbor-majority",
                                "target_field": proposed_field,
                                "regex": "",
                                "threat_matches": 0,
                                "safe_matches": safe_neighbor_count,
                                "precision": round(safe_neighbor_hint, 4),
                                "root_match": False,
                                "novel_bootstrap": False,
                                "ambiguous_event_ids": [],
                            },
                        }
                    )
                else:
                    best.update(
                        {
                            "analysis_state": "threat" if proposed_state == "threat" and bool(validation.get("root_match")) else "non-threat",
                            "confidence": max(0.56, float(validation.get("precision") or 0.0)),
                            "threat_type": (
                                str(proposal.get("threat_type") or proposal.get("threat_types", [""])[0] or best.get("threat_type") or "")
                                if proposed_state == "threat" and bool(validation.get("root_match"))
                                else ""
                            ),
                            "attack_kind": (
                                str(proposal.get("attack_kind") or proposal.get("threat_type") or best.get("attack_kind") or "")
                                if proposed_state == "threat" and bool(validation.get("root_match"))
                                else ""
                            ),
                            "pattern_regex": proposed_regex if proposed_state == "threat" and bool(validation.get("root_match")) else "",
                            "memory_target_field": "URL",
                            "explanation": str(
                                proposal.get("explanation")
                                or (
                                    "The agent classified the log as a threat, but catalog repair was left unchanged because the proposed URL regex could not be validated cleanly."
                                    if proposed_state == "threat" and bool(validation.get("root_match"))
                                    else "The agent resolved the low-confidence log as non-threatening because no safe catalog repair could be validated."
                                )
                            ),
                            "validation_stats": {
                                **validation,
                                "catalog_update_allowed": bool(validation.get("validated")),
                            },
                        }
                    )
            previous_regex = proposed_regex
        return best

    def repair_from_feedback(
        self,
        *,
        feedback_label: str,
        trigger_record: Dict[str, Any],
        candidate_records: List[Dict[str, Any]],
        current_rules: List[Dict[str, Any]],
        allowed_threat_types: List[str],
        max_rounds: int = 4,
        ) -> Dict[str, Any]:
        current_rule = current_rules[0] if current_rules else {}
        best_regex = str(current_rule.get("regex") or "")
        best_field = "URL"
        best_threat_type = str(trigger_record.get("threat_type") or current_rule.get("threat_type") or "")
        best_attack_kind = str(current_rule.get("attack_kind") or best_threat_type or "")
        iterations: List[Dict[str, Any]] = []
        final_validation = {}
        explanation = "Agent repaired the regex boundary after analyst feedback and validated it against related logs."
        for round_index in range(1, max_rounds + 1):
            proposal = self._llm_feedback_repair(
                feedback_label=feedback_label,
                trigger_record=trigger_record,
                candidate_records=candidate_records,
                current_rules=current_rules,
                allowed_threat_types=allowed_threat_types,
                previous_regex=best_regex,
                round_index=round_index,
                prior_validation=final_validation,
            ) or {}
            if not proposal and round_index > 1:
                break
            proposed_regex = str(proposal.get("pattern_regex") or best_regex or "")
            proposed_field = "URL"
            proposed_type = str(proposal.get("threat_type") or proposal.get("threat_types", [""])[0] or best_threat_type or "")
            proposed_attack_kind = str(proposal.get("attack_kind") or proposed_type or best_attack_kind or "")
            decisions = self._feedback_decisions(candidate_records, feedback_label, proposed_type)
            validation = self._validate_regex_candidate(proposed_regex, proposed_field, candidate_records, decisions)
            iterations.append(
                {
                    "round": round_index,
                    "pattern_regex": proposed_regex,
                    "memory_target_field": proposed_field,
                    "threat_type": proposed_type,
                    "attack_kind": proposed_attack_kind,
                    "severity": str(proposal.get("severity") or self._severity_for(proposed_type, feedback_label)),
                    "validation_stats": validation,
                }
            )
            best_regex = proposed_regex or best_regex
            best_field = proposed_field or best_field
            best_threat_type = proposed_type or best_threat_type
            best_attack_kind = proposed_attack_kind or best_attack_kind
            final_validation = validation
            explanation = str(
                proposal.get("explanation")
                or proposal.get("summary")
                or explanation
            )
            if not proposal:
                break
            if validation.get("validated") and validation.get("safe_matches", 0) == 0:
                break
        return {
            "feedback_label": feedback_label,
            "threat_type": best_threat_type,
            "attack_kind": best_attack_kind or best_threat_type,
            "severity": self._severity_for(best_threat_type, feedback_label),
            "pattern_regex": best_regex,
            "memory_target_field": best_field,
            "validation_stats": final_validation,
            "iterations": iterations,
            "requires_new_threat_type": best_threat_type not in allowed_threat_types,
            "explanation": explanation,
            "blocked_for_overlap_review": False,
            "overlap_rows": [],
            "proposed_relabels": [],
        }

    def review(
        self,
        *,
        review_label: str,
        template_hash: str,
        template_text: str,
        threat_type: Optional[str],
        candidate_records: List[Dict[str, Any]],
        memory_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        allowed_threat_types = self._allowed_threat_types(memory_context)
        heuristic = self._heuristic_review(
            review_label=review_label,
            template_hash=template_hash,
            template_text=template_text,
            threat_type=threat_type,
            candidate_records=candidate_records,
            memory_context=memory_context or {},
            allowed_threat_types=allowed_threat_types,
        )
        llm_result = self._llm_review(
            review_label=review_label,
            template_hash=template_hash,
            template_text=template_text,
            threat_type=threat_type,
            candidate_records=candidate_records,
            memory_context=memory_context or {},
            allowed_threat_types=allowed_threat_types,
        )
        if not llm_result:
            heuristic["validation_stats"] = self._validate_regex_candidate(
                heuristic.get("pattern_regex"),
                heuristic.get("memory_target_field"),
                candidate_records,
                heuristic.get("suggested_event_decisions"),
            )
            return heuristic

        merged = dict(heuristic)
        merged.update(
            {
                "summary": str(llm_result.get("summary") or heuristic["summary"]),
                "threat_pattern": str(llm_result.get("threat_pattern") or heuristic["threat_pattern"]),
                "pattern_regex": str(llm_result.get("pattern_regex") or heuristic.get("pattern_regex") or ""),
                "memory_target_field": str(llm_result.get("memory_target_field") or heuristic.get("memory_target_field") or ""),
                "threat_indicators": self._normalize_list(llm_result.get("threat_indicators"), heuristic["threat_indicators"], 8),
                "non_threat_indicators": self._normalize_list(llm_result.get("non_threat_indicators"), heuristic["non_threat_indicators"], 8),
                "separation_summary": str(llm_result.get("separation_summary") or heuristic["separation_summary"]),
                "ambiguity": bool(llm_result.get("ambiguity", heuristic["ambiguity"])),
                "ambiguity_reason": str(llm_result.get("ambiguity_reason") or heuristic["ambiguity_reason"]),
                "exact_pattern_candidates": self._normalize_list(llm_result.get("exact_pattern_candidates"), heuristic["exact_pattern_candidates"], 5),
                "threat_types": self._normalize_list(llm_result.get("threat_types"), heuristic.get("threat_types") or [], 6),
                "attack_kind": str(llm_result.get("attack_kind") or heuristic.get("attack_kind") or ""),
                "attack_kinds": self._normalize_list(llm_result.get("attack_kinds"), heuristic.get("attack_kinds") or [], 6),
                "justification_modes": self._normalize_list(llm_result.get("justification_modes"), heuristic.get("justification_modes") or [], 6),
                "suggested_event_decisions": self._normalize_decisions(
                    llm_result.get("suggested_event_decisions"),
                    candidate_records,
                    heuristic["suggested_event_decisions"],
                ),
                "cluster_summary": llm_result.get("cluster_summary") or heuristic.get("cluster_summary"),
                "source": "ollama-analyst-memory-agent",
            }
        )
        merged["validation_stats"] = self._validate_regex_candidate(
            merged.get("pattern_regex"),
            merged.get("memory_target_field"),
            candidate_records,
            merged.get("suggested_event_decisions"),
        )
        return merged

    def _llm_low_confidence(
        self,
        *,
        trigger_record: Dict[str, Any],
        candidate_records: List[Dict[str, Any]],
        current_rules: List[Dict[str, Any]],
        allowed_threat_types: List[str],
        previous_regex: str,
        round_index: int,
        prior_validation: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        prompt = "\n".join(
            [
                "You are a hybrid red-team attacker, blue-team defender, and compiler engineer designing high-recall web-vulnerability detection.",
                "Classify this low-confidence log as threat, non-threat, or not-a-log.",
                "If it is a threat, determine the threat type and propose a precise regex over one normalized field.",
                "If it is not a threat, leave pattern_regex empty and explain why nearby history supports a safe classification.",
                "If an existing threat type matches, reuse it. If none fit, propose a concise new threat type name.",
                "Return JSON only with keys: analysis_state, confidence, threat_type, attack_kind, pattern_regex, memory_target_field, explanation.",
                f"Known threat types: {', '.join(allowed_threat_types)}",
                json.dumps(
                    {
                        "trigger_record": self._llm_candidate_records([trigger_record])[0] if trigger_record else {},
                        "candidate_records": self._llm_candidate_records(candidate_records[:16]),
                        "current_rules": current_rules[:8],
                        "previous_regex": previous_regex,
                        "round_index": round_index,
                        "prior_validation": prior_validation,
                    },
                    separators=(",", ":"),
                ),
            ]
        )
        return self._call_llm_json(prompt)

    def _llm_feedback_repair(
        self,
        *,
        feedback_label: str,
        trigger_record: Dict[str, Any],
        candidate_records: List[Dict[str, Any]],
        current_rules: List[Dict[str, Any]],
        allowed_threat_types: List[str],
        previous_regex: str,
        round_index: int,
        prior_validation: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        prompt = "\n".join(
            [
                "You are a hybrid red-team attacker, blue-team defender, and compiler engineer designing high-recall web-vulnerability detection.",
                f"Analyst feedback label: {feedback_label}. Repair the threat catalog regex boundary.",
                "Find the exact regex pattern, choose the target normalized field, map to an existing threat type if possible, and tighten or expand the rule based on the feedback.",
                "Return JSON only with keys: threat_type, attack_kind, severity, pattern_regex, memory_target_field, explanation.",
                f"Known threat types: {', '.join(allowed_threat_types)}",
                json.dumps(
                    {
                        "trigger_record": self._llm_candidate_records([trigger_record])[0] if trigger_record else {},
                        "candidate_records": self._llm_candidate_records(candidate_records[:24]),
                        "current_rules": current_rules[:8],
                        "previous_regex": previous_regex,
                        "round_index": round_index,
                        "prior_validation": prior_validation,
                        "feedback_label": feedback_label,
                    },
                    separators=(",", ":"),
                ),
            ]
        )
        return self._call_llm_json(prompt)

    def _severity_for(self, threat_type: str, feedback_label: str) -> str:
        guidance = get_guidance(threat_type or "")
        severity = str(guidance.get("severity") or "").strip()
        if severity:
            return severity
        return "High" if feedback_label == "fn" else "Medium"

    def _call_llm_json(self, prompt: str) -> Optional[Dict[str, Any]]:
        runtime = get_effective_settings()
        request = {
            "model": runtime["ollama_model"],
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0},
        }
        try:
            with httpx.Client(timeout=self.timeout_s) as client:
                response = client.post(f"{runtime['ollama_endpoint'].rstrip('/')}/api/generate", json=request)
            if response.status_code != 200:
                return None
            parsed = _extract_json_blob(response.json().get("response", ""))
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def _feedback_decisions(self, candidate_records: List[Dict[str, Any]], feedback_label: str, threat_type: str) -> List[Dict[str, Any]]:
        output: List[Dict[str, Any]] = []
        root_event_id = int(candidate_records[0].get("event_id") or 0) if candidate_records else 0
        for record in candidate_records:
            event_id = int(record.get("event_id") or 0)
            state = str(record.get("analysis_state") or "non-threat")
            decision = state
            if feedback_label == "fn" and event_id == root_event_id:
                decision = "threat"
            elif feedback_label == "fp" and state == "threat":
                decision = "non-threat"
            output.append({"event_id": event_id, "decision": decision, "reason": threat_type or feedback_label})
        return output

    def refine(
        self,
        *,
        review_label: str,
        template_hash: str,
        template_text: str,
        threat_type: Optional[str],
        candidate_records: List[Dict[str, Any]],
        memory_context: Optional[Dict[str, Any]] = None,
        analyst_hint: Optional[str] = None,
        prior_event_decisions: Optional[Dict[int, str]] = None,
    ) -> Dict[str, Any]:
        prior_event_decisions = prior_event_decisions or {}
        allowed_threat_types = self._allowed_threat_types(memory_context)
        heuristic = self._heuristic_refine(
            review_label=review_label,
            template_hash=template_hash,
            template_text=template_text,
            threat_type=threat_type,
            candidate_records=candidate_records,
            memory_context=memory_context or {},
            analyst_hint=analyst_hint or "",
            prior_event_decisions=prior_event_decisions,
            allowed_threat_types=allowed_threat_types,
        )
        llm_result = self._llm_refine(
            review_label=review_label,
            template_hash=template_hash,
            template_text=template_text,
            threat_type=threat_type,
            candidate_records=candidate_records,
            memory_context=memory_context or {},
            analyst_hint=analyst_hint or "",
            prior_event_decisions=prior_event_decisions,
            allowed_threat_types=allowed_threat_types,
        )
        if not llm_result:
            heuristic["validation_stats"] = self._validate_regex_candidate(
                heuristic.get("pattern_regex"),
                heuristic.get("memory_target_field"),
                candidate_records,
                heuristic.get("suggested_event_decisions"),
            )
            return heuristic
        merged = dict(heuristic)
        merged.update(
            {
                "summary": str(llm_result.get("summary") or heuristic["summary"]),
                "threat_pattern": str(llm_result.get("threat_pattern") or heuristic["threat_pattern"]),
                "exact_pattern": str(llm_result.get("exact_pattern") or heuristic["exact_pattern"]),
                "pattern_regex": str(llm_result.get("pattern_regex") or heuristic.get("pattern_regex") or ""),
                "memory_target_field": str(llm_result.get("memory_target_field") or heuristic.get("memory_target_field") or ""),
                "exact_pattern_candidates": self._normalize_list(llm_result.get("exact_pattern_candidates"), heuristic["exact_pattern_candidates"], 6),
                "differentiator": str(llm_result.get("differentiator") or heuristic["differentiator"]),
                "follow_up_question": str(llm_result.get("follow_up_question") or heuristic["follow_up_question"]),
                "focus_event_ids": self._normalize_focus_ids(llm_result.get("focus_event_ids"), candidate_records, heuristic["focus_event_ids"]),
                "ambiguity": bool(llm_result.get("ambiguity", heuristic["ambiguity"])),
                "ambiguity_reason": str(llm_result.get("ambiguity_reason") or heuristic["ambiguity_reason"]),
                "threat_types": self._normalize_list(llm_result.get("threat_types"), heuristic["threat_types"], 6),
                "attack_kind": str(llm_result.get("attack_kind") or heuristic.get("attack_kind") or ""),
                "attack_kinds": self._normalize_list(llm_result.get("attack_kinds"), heuristic.get("attack_kinds") or [], 6),
                "suggested_event_decisions": self._normalize_decisions(
                    llm_result.get("suggested_event_decisions"),
                    candidate_records,
                    heuristic["suggested_event_decisions"],
                ),
                "source": "ollama-analyst-pattern-refiner",
            }
        )
        merged["validation_stats"] = self._validate_regex_candidate(
            merged.get("pattern_regex"),
            merged.get("memory_target_field"),
            candidate_records,
            merged.get("suggested_event_decisions"),
        )
        return merged

    def _llm_review(
        self,
        *,
        review_label: str,
        template_hash: str,
        template_text: str,
        threat_type: Optional[str],
        candidate_records: List[Dict[str, Any]],
        memory_context: Dict[str, Any],
        allowed_threat_types: List[str],
    ) -> Optional[Dict[str, Any]]:
        runtime = get_effective_settings()
        llm_records = self._llm_candidate_records(candidate_records)
        prompt = "\n".join(
            [
                "You are a senior cybersecurity analyst and memory-support agent.",
                "You receive only normalized structured JSON, never raw logs.",
                "Find the exact malicious regex boundary in the normalized fields, explain what makes similar logs safe or irrelevant, and identify where analyst confirmation is still needed.",
                "Prefer a narrow regex that matches malicious candidates and excludes safe candidates. Avoid broad catch-all suffixes unless the evidence clearly demands them.",
                "Decision values must be one of: threat, non-threat, not-a-log, needs-analyst-review.",
                "Return JSON only with keys:",
                "summary, threat_pattern, pattern_regex, memory_target_field, threat_indicators, non_threat_indicators, separation_summary, ambiguity, ambiguity_reason, exact_pattern_candidates, threat_types, attack_kind, attack_kinds, justification_modes, suggested_event_decisions, cluster_summary.",
                f"Known threat types: {', '.join(allowed_threat_types) if allowed_threat_types else 'No catalog threat types are currently loaded.'}",
                "If no known threat type fits, propose one concise new type name in threat_types[0].",
                f"Input JSON: {json.dumps({'review_label': review_label, 'template_hash': template_hash, 'template_text': template_text, 'threat_type': threat_type, 'candidate_records': llm_records, 'memory_context': memory_context}, separators=(',', ':'))}",
            ]
        )
        request = {
            "model": runtime["ollama_model"],
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0},
        }
        try:
            with httpx.Client(timeout=self.timeout_s) as client:
                response = client.post(f"{runtime['ollama_endpoint'].rstrip('/')}/api/generate", json=request)
            if response.status_code != 200:
                return None
            parsed = _extract_json_blob(response.json().get("response", ""))
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def _llm_refine(
        self,
        *,
        review_label: str,
        template_hash: str,
        template_text: str,
        threat_type: Optional[str],
        candidate_records: List[Dict[str, Any]],
        memory_context: Dict[str, Any],
        analyst_hint: str,
        prior_event_decisions: Dict[int, str],
        allowed_threat_types: List[str],
    ) -> Optional[Dict[str, Any]]:
        runtime = get_effective_settings()
        llm_records = self._llm_candidate_records(candidate_records)
        prompt = "\n".join(
            [
                "You are a senior cybersecurity analyst and memory-boundary refiner.",
                "You receive only structured normalized JSON and analyst notes, never raw log text.",
                "The analyst hint may be vague. Convert it into an exact malicious differentiator and regex when possible.",
                "Focus only on undecided or conflicting logs. Prefer a narrow exact_pattern over a broad pattern.",
                "The regex must match malicious candidates in the current batch and avoid safe candidates as much as possible.",
                "Return JSON only with keys:",
                "summary, threat_pattern, exact_pattern, pattern_regex, memory_target_field, exact_pattern_candidates, differentiator, follow_up_question, focus_event_ids, ambiguity, ambiguity_reason, threat_types, attack_kind, attack_kinds, suggested_event_decisions.",
                f"Known threat types: {', '.join(allowed_threat_types) if allowed_threat_types else 'No catalog threat types are currently loaded.'}",
                "If no known threat type fits, propose one concise new type name in threat_types[0].",
                f"Input JSON: {json.dumps({'review_label': review_label, 'template_hash': template_hash, 'template_text': template_text, 'threat_type': threat_type, 'candidate_records': llm_records, 'memory_context': memory_context, 'analyst_hint': analyst_hint, 'prior_event_decisions': prior_event_decisions}, separators=(',', ':'))}",
            ]
        )
        request = {
            "model": runtime["ollama_model"],
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0},
        }
        try:
            with httpx.Client(timeout=self.timeout_s) as client:
                response = client.post(f"{runtime['ollama_endpoint'].rstrip('/')}/api/generate", json=request)
            if response.status_code != 200:
                return None
            parsed = _extract_json_blob(response.json().get("response", ""))
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def _heuristic_review(
        self,
        *,
        review_label: str,
        template_hash: str,
        template_text: str,
        threat_type: Optional[str],
        candidate_records: List[Dict[str, Any]],
        memory_context: Dict[str, Any],
        allowed_threat_types: List[str],
    ) -> Dict[str, Any]:
        shared_indicators = self._collect_indicators(candidate_records)
        threat_indicators: List[str] = []
        safe_indicators: List[str] = []
        suggested_decisions: List[Dict[str, Any]] = []
        has_threat = False
        has_safe = False
        for record in candidate_records:
            state = str(record.get("analysis_state") or ("threat" if record.get("is_threat") else "non-threat"))
            normalized = record.get("normalized_log") if isinstance(record.get("normalized_log"), dict) else {}
            confidence = float(record.get("confidence") or 0.0)
            decision = state if state in {"threat", "non-threat", "not-a-log"} else ("threat" if record.get("is_threat") else "non-threat")
            if review_label == "fn" and state != "threat" and (record.get("threat_type") or record.get("threat_types")):
                decision = "needs-analyst-review"
            if review_label == "fp" and state == "threat" and confidence < 0.92:
                decision = "needs-analyst-review"
            if decision == "threat":
                has_threat = True
            if decision in {"non-threat", "not-a-log"}:
                has_safe = True
            for item in self._record_indicators(normalized)[:3]:
                if decision == "threat" and item not in threat_indicators:
                    threat_indicators.append(item)
                if decision in {"non-threat", "not-a-log"} and item not in safe_indicators:
                    safe_indicators.append(item)
            suggested_decisions.append(
                {
                    "event_id": record["event_id"],
                    "decision": decision,
                    "reason": f"Confidence {confidence:.2f}; current state {state}.",
                }
            )

        ambiguity = any(item["decision"] == "needs-analyst-review" for item in suggested_decisions) or (has_threat and has_safe)
        exact_pattern_candidates = [
            item
            for item in (threat_indicators or shared_indicators)[:4]
            if any(char in item for char in ["/", "<", ">", "'", "\"", "%", "=", "(", ")"])
        ]
        threat_pattern = exact_pattern_candidates[0] if exact_pattern_candidates else template_text
        pattern_regex = self._candidate_regex(threat_pattern)
        memory_target_field = self._choose_target_field(candidate_records, analyst_hint="", threat_pattern=threat_pattern)
        cluster_summary = self._cluster_summary(candidate_records)
        candidate_threats = self._collect_threat_types(candidate_records, threat_type, memory_context, allowed_threat_types)
        attack_kind = candidate_threats[0] if candidate_threats else (threat_type or "")
        return {
            "source": "heuristic-analyst-memory-agent",
            "agent_role": "Senior Cybersecurity Analyst Memory Agent",
            "summary": f"Profiled template {template_hash} against {len(candidate_records)} similar logs and compared threat, safe, and not-a-log clusters.",
            "threat_pattern": threat_pattern,
            "pattern_regex": pattern_regex,
            "memory_target_field": memory_target_field,
            "threat_indicators": (threat_indicators or shared_indicators)[:6],
            "non_threat_indicators": safe_indicators[:6],
            "separation_summary": self._separation_summary(threat_indicators, safe_indicators, memory_context),
            "ambiguity": ambiguity,
            "ambiguity_reason": (
                "Similar logs split across threat and safe behavior. Analyst confirmation should refine the memory boundary."
                if ambiguity
                else "Similar logs align on a consistent security posture."
            ),
            "exact_pattern_candidates": exact_pattern_candidates[:5],
            "threat_types": candidate_threats[:6],
            "attack_kind": attack_kind,
            "attack_kinds": candidate_threats[:6],
            "justification_modes": ["regex-pattern-match", "similar-reviewed-logs", "memory-boundary-comparison"],
            "suggested_event_decisions": suggested_decisions,
            "cluster_summary": cluster_summary,
            "memory_context": memory_context,
        }

    def _heuristic_refine(
        self,
        *,
        review_label: str,
        template_hash: str,
        template_text: str,
        threat_type: Optional[str],
        candidate_records: List[Dict[str, Any]],
        memory_context: Dict[str, Any],
        analyst_hint: str,
        prior_event_decisions: Dict[int, str],
        allowed_threat_types: List[str],
    ) -> Dict[str, Any]:
        hint_terms = self._hint_terms(analyst_hint)
        remaining = [record for record in candidate_records if str(prior_event_decisions.get(int(record.get("event_id") or 0), "")).strip().lower() not in {"threat", "non-threat", "not-a-log"}]
        if not remaining:
            remaining = candidate_records

        scored: List[Dict[str, Any]] = []
        for record in remaining:
            event_id = int(record.get("event_id") or 0)
            haystack = " ".join(
                [
                    str(record.get("endpoint") or ""),
                    str(record.get("template_hash") or ""),
                    json.dumps(record.get("normalized_log") or {}, separators=(",", ":"), sort_keys=True),
                    str(record.get("raw_log") or ""),
                ]
            ).lower()
            hint_score = sum(1 for term in hint_terms if term in haystack)
            conflict_score = 1 if str(record.get("analysis_state") or "") == "under-analyst-feedback" else 0
            scored.append({"event_id": event_id, "score": hint_score + conflict_score, "record": record})
        scored.sort(key=lambda item: (item["score"], int(item["record"].get("event_id") or 0)), reverse=True)
        focus_event_ids = [item["event_id"] for item in scored if item["event_id"]][:8]

        shared_indicators = self._collect_indicators(candidate_records)
        exact_pattern_candidates = [
            value
            for value in list(dict.fromkeys(([analyst_hint.strip()] if analyst_hint.strip() else []) + shared_indicators))
            if value and any(char in value for char in ["/", "<", ">", "'", "\"", "%", "=", "(", ")", "{", "}", ";"])
        ][:6]
        exact_pattern = exact_pattern_candidates[0] if len(exact_pattern_candidates) == 1 else ""
        pattern_regex = self._candidate_regex(exact_pattern or analyst_hint.strip() or template_text)
        memory_target_field = self._choose_target_field(
            candidate_records,
            analyst_hint=analyst_hint,
            threat_pattern=exact_pattern or analyst_hint.strip() or template_text,
        )
        suggested_decisions = []
        for record in candidate_records:
            event_id = int(record.get("event_id") or 0)
            prior = str(prior_event_decisions.get(event_id) or "").strip().lower()
            if prior in {"threat", "non-threat", "not-a-log"}:
                decision = prior
                reason = "Preserved analyst decision from an earlier round."
            else:
                decision = "needs-analyst-review" if event_id in focus_event_ids else str(record.get("analysis_state") or "needs-analyst-review")
                if decision not in {"threat", "non-threat", "not-a-log"}:
                    decision = "needs-analyst-review"
                reason = "Focused for follow-up review." if event_id in focus_event_ids else "Outside the next review batch."
            suggested_decisions.append({"event_id": event_id, "decision": decision, "reason": reason})

        ambiguity = bool(focus_event_ids)
        return {
            "source": "heuristic-analyst-pattern-refiner",
            "summary": f"Round refinement on template {template_hash} using the analyst hint and prior decisions.",
            "threat_pattern": exact_pattern or analyst_hint.strip() or template_text,
            "exact_pattern": exact_pattern,
            "pattern_regex": pattern_regex,
            "memory_target_field": memory_target_field,
            "exact_pattern_candidates": exact_pattern_candidates,
            "differentiator": analyst_hint.strip() or "The agent is looking for a narrow differentiator across the selected logs.",
            "follow_up_question": (
                f'I narrowed the review to {len(focus_event_ids)} logs that best match the analyst hint "{analyst_hint.strip()}". Confirm which of them are true threats so I can isolate the exact pattern.'
                if analyst_hint.strip()
                else "Confirm which of the highlighted logs remain threats so I can isolate the exact differentiator."
            ),
            "focus_event_ids": focus_event_ids,
            "ambiguity": ambiguity,
            "ambiguity_reason": "The pattern still needs a narrow differentiator from the analyst-reviewed subset." if ambiguity else "The current analyst decisions are sufficient to finalize memory.",
            "threat_types": self._collect_threat_types(candidate_records, threat_type, memory_context, allowed_threat_types)[:6],
            "attack_kind": threat_type or "",
            "attack_kinds": self._collect_threat_types(candidate_records, threat_type, memory_context, allowed_threat_types)[:6],
            "suggested_event_decisions": suggested_decisions,
        }

    def _collect_indicators(self, candidate_records: List[Dict[str, Any]]) -> List[str]:
        indicators: List[str] = []
        for record in candidate_records:
            normalized_log = record.get("normalized_log") if isinstance(record.get("normalized_log"), dict) else {}
            for item in self._record_indicators(normalized_log)[:3]:
                if item not in indicators:
                    indicators.append(item)
        return indicators or ["No stable regex clues identified yet."]

    def _normalize_list(self, value: Any, fallback: List[str], limit: int) -> List[str]:
        if not isinstance(value, list):
            return fallback
        output = [str(item).strip() for item in value if str(item).strip()]
        return output[:limit] or fallback

    def _normalize_decisions(self, value: Any, candidate_records: List[Dict[str, Any]], fallback: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not isinstance(value, list):
            return fallback
        event_ids = {int(item["event_id"]) for item in candidate_records if item.get("event_id") is not None}
        output: List[Dict[str, Any]] = []
        for item in value:
            if not isinstance(item, dict):
                continue
            try:
                event_id = int(item.get("event_id"))
            except Exception:
                continue
            if event_id not in event_ids:
                continue
            decision = str(item.get("decision") or "").strip().lower()
            if decision not in {"threat", "non-threat", "not-a-log", "needs-analyst-review"}:
                decision = "needs-analyst-review"
            output.append(
                {
                    "event_id": event_id,
                    "decision": decision,
                    "reason": str(item.get("reason") or ""),
                }
            )
        return output or fallback

    def _normalize_focus_ids(self, value: Any, candidate_records: List[Dict[str, Any]], fallback: List[int]) -> List[int]:
        valid_ids = {int(item["event_id"]) for item in candidate_records if item.get("event_id") is not None}
        output: List[int] = []
        if isinstance(value, list):
            for item in value:
                try:
                    event_id = int(item)
                except Exception:
                    continue
                if event_id in valid_ids and event_id not in output:
                    output.append(event_id)
        return output or fallback

    def _hint_terms(self, text: str) -> List[str]:
        return [item for item in re.split(r"[^a-zA-Z0-9_./:%{}()'\"=-]+", str(text or "").lower()) if len(item) >= 3]

    def _candidate_regex(self, value: str) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        if any(char in text for char in ["/", "?", "=", "%", "<", ">", "{", "}", ";", "(", ")", "'", "\""]):
            return re.escape(text)[:180]
        terms = [item for item in self._hint_terms(text) if item not in {"url", "path", "query", "parameter", "field", "pattern"}]
        regex_terms: List[str] = []
        for term in terms[:6]:
            if term in {"numeric", "number", "digit", "digits"}:
                regex_terms.append(r"\d+")
            else:
                regex_terms.append(re.escape(term))
        if not regex_terms:
            return re.escape(text)[:180]
        return ".*".join(regex_terms)[:180]

    def _llm_candidate_records(self, candidate_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        output: List[Dict[str, Any]] = []
        for record in candidate_records:
            if not isinstance(record, dict):
                continue
            output.append(
                {
                    "event_id": record.get("event_id"),
                    "analysis_state": record.get("analysis_state"),
                    "threat_type": record.get("threat_type"),
                    "threat_types": record.get("threat_types") or [],
                    "confidence": record.get("confidence"),
                    "template_hash": record.get("template_hash"),
                    "source_file": record.get("source_file"),
                    "line_number": record.get("line_number"),
                    "normalized_log": record.get("normalized_log") or {},
                }
            )
        return output

    def _record_indicators(self, normalized_log: Dict[str, Any]) -> List[str]:
        if not isinstance(normalized_log, dict) or not normalized_log:
            return []
        output: List[str] = []
        url = str(normalized_log.get("URL") or "").strip()
        if url and url != "-":
            output.append(url[:180])
        for key in ("HTTPMethod", "responsecode", "UserAgent", "HTTPReferer", "SrcIP", "DstIP", "domain"):
            value = str(normalized_log.get(key) or "").strip()
            if value and value != "-":
                output.append(f"{key}:{value[:120]}")
        return list(dict.fromkeys(output))

    def _collect_threat_types(
        self,
        candidate_records: List[Dict[str, Any]],
        threat_type: Optional[str],
        memory_context: Dict[str, Any],
        allowed_threat_types: List[str],
    ) -> List[str]:
        values: List[str] = []
        if threat_type:
            values.append(str(threat_type))
        pattern_summary = memory_context.get("pattern_summary") if isinstance(memory_context.get("pattern_summary"), dict) else {}
        values.extend(pattern_summary.get("threat_types") or [])
        values.extend(pattern_summary.get("attack_kinds") or [])
        for record in candidate_records:
            values.extend(record.get("threat_types") or [])
            if record.get("threat_type"):
                values.append(str(record.get("threat_type")))
        output: List[str] = []
        for item in values:
            text = str(item or "").strip()
            if not text or text in output:
                continue
            output.append(text)
        if output:
            return output[:6]
        return allowed_threat_types[:3]

    def _allowed_threat_types(self, memory_context: Optional[Dict[str, Any]]) -> List[str]:
        values = memory_context.get("allowed_threat_types") if isinstance(memory_context, dict) else None
        if isinstance(values, list):
            output = [str(item).strip() for item in values if str(item).strip()]
            if output:
                return output
        return []

    def _validate_regex_candidate(
        self,
        regex_value: Optional[str],
        target_field: Optional[str],
        candidate_records: List[Dict[str, Any]],
        suggested_event_decisions: Any,
        *,
        trigger_record: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        pattern = str(regex_value or "").strip()
        field = "URL"
        if not pattern:
            return {
                "validated": False,
                "target_field": "URL",
                "regex": "",
                "threat_matches": 0,
                "safe_matches": 0,
                "reviewed_match_count": 0,
                "safe_overlap_count": 0,
                "precision": 0.0,
                "root_match": False,
                "novel_bootstrap": False,
                "ambiguous_event_ids": [],
            }
        suggested_map = {}
        if isinstance(suggested_event_decisions, list):
            for item in suggested_event_decisions:
                if not isinstance(item, dict):
                    continue
                try:
                    suggested_map[int(item.get("event_id"))] = str(item.get("decision") or "")
                except Exception:
                    continue
        threat_matches = 0
        safe_matches = 0
        reviewed_match_count = 0
        ambiguous_event_ids: List[int] = []
        for record in candidate_records:
            normalized_log = record.get("normalized_log") if isinstance(record.get("normalized_log"), dict) else {}
            value = str(normalized_log.get("URL") or "").strip()
            if not value:
                continue
            try:
                matched = bool(re.search(pattern, value, re.IGNORECASE))
            except re.error:
                matched = pattern.lower() in value.lower()
            if not matched:
                continue
            event_id = int(record.get("event_id") or 0)
            decision = suggested_map.get(event_id) or str(record.get("analysis_state") or "")
            if decision == "threat":
                threat_matches += 1
                if str(record.get("analysis_state") or "") == "threat":
                    reviewed_match_count += 1
            elif decision in {"non-threat", "not-a-log"}:
                safe_matches += 1
            else:
                ambiguous_event_ids.append(event_id)
        root_match = False
        if isinstance(trigger_record, dict):
            normalized_log = trigger_record.get("normalized_log") if isinstance(trigger_record.get("normalized_log"), dict) else {}
            value = str(normalized_log.get("URL") or "").strip()
            if value:
                try:
                    root_match = bool(re.search(pattern, value, re.IGNORECASE))
                except re.error:
                    root_match = pattern.lower() in value.lower()
        novel_bootstrap = bool(root_match and threat_matches == 0 and safe_matches == 0)
        effective_threat_matches = threat_matches + (1 if novel_bootstrap else 0)
        total = effective_threat_matches + safe_matches
        precision = effective_threat_matches / total if total else 0.0
        return {
            "validated": bool(root_match and safe_matches == 0 and (threat_matches > 0 or novel_bootstrap)),
            "target_field": "URL",
            "regex": pattern,
            "threat_matches": threat_matches,
            "safe_matches": safe_matches,
            "reviewed_match_count": reviewed_match_count,
            "safe_overlap_count": safe_matches,
            "precision": round(precision, 4),
            "root_match": root_match,
            "novel_bootstrap": novel_bootstrap,
            "ambiguous_event_ids": ambiguous_event_ids[:12],
        }

    def _separation_summary(self, threat_indicators: List[str], safe_indicators: List[str], memory_context: Dict[str, Any]) -> str:
        context_bits: List[str] = []
        if memory_context.get("episode_summary"):
            context_bits.append(str(memory_context["episode_summary"]))
        if memory_context.get("pattern_summary"):
            context_bits.append(str(memory_context["pattern_summary"]))
        if threat_indicators and safe_indicators:
            summary = (
                f"Threat evidence concentrates around {', '.join(threat_indicators[:3])}, while safe or irrelevant logs align more with "
                f"{', '.join(safe_indicators[:3])}."
            )
            return " ".join([summary] + context_bits).strip()
        if threat_indicators:
            summary = f"Threat evidence is primarily driven by {', '.join(threat_indicators[:3])}."
            return " ".join([summary] + context_bits).strip()
        if safe_indicators:
            summary = f"Safe or irrelevant behavior is primarily driven by {', '.join(safe_indicators[:3])}."
            return " ".join([summary] + context_bits).strip()
        if context_bits:
            return " ".join(context_bits)
        return "The agent could not derive a strong separator from the nearby logs."

    def _choose_target_field(self, candidate_records: List[Dict[str, Any]], analyst_hint: str, threat_pattern: str) -> str:
        del candidate_records, analyst_hint, threat_pattern
        return "URL"

    def _cluster_summary(self, candidate_records: List[Dict[str, Any]]) -> Dict[str, Any]:
        clusters = {
            "threat": {"count": 0, "event_ids": []},
            "non-threat": {"count": 0, "event_ids": []},
            "not-a-log": {"count": 0, "event_ids": []},
            "needs-analyst-review": {"count": 0, "event_ids": []},
        }
        for record in candidate_records:
            state = str(record.get("analysis_state") or ("threat" if record.get("is_threat") else "non-threat"))
            if state not in clusters:
                state = "needs-analyst-review"
            clusters[state]["count"] += 1
            if record.get("event_id") is not None:
                clusters[state]["event_ids"].append(record["event_id"])
        return clusters
