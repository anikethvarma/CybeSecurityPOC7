import json
from typing import Dict, Any, Optional, List
from datetime import datetime

from .llm_client import LlmClient, select_fewshot_examples
from .settings import settings
from .models import Detection
from .log_parser import decode_raw_log
from .rules import match_rules
from .anomaly import AnomalyScorer
from .threats import BENIGN_LABEL, list_threat_names
from .runtime_settings import get_effective_settings


def normalize_threat(value: str) -> str:
    if not value:
        return "Suspicious Activity"
    low = value.strip().lower()
    if low in {"benign", "no threat", "none", "normal"}:
        return BENIGN_LABEL
    for t in list_threat_names():
        if value.strip().lower() == t.lower():
            return t
    for t in list_threat_names():
        if t.lower() in value.lower() or value.lower() in t.lower():
            return t
    return value.strip()


def normalize_event(event: Dict[str, Any]) -> Dict[str, Any]:
    if "raw" in event or "raw_log" in event or "log" in event:
        raw = event.get("raw") or event.get("raw_log") or event.get("log") or ""
        decoded = decode_raw_log(raw)
    else:
        decoded = dict(event)

    request = decoded.get("request") or ""
    method = decoded.get("method") or ""
    url = decoded.get("url") or ""
    status = decoded.get("status") or ""
    user_agent = decoded.get("user_agent") or decoded.get("ua") or ""

    return {
        "request": request,
        "method": method,
        "url": url,
        "status": status,
        "user_agent": user_agent,
        "query": decoded.get("query") or "",
        "raw": decoded,
    }


def build_detection(event: Dict[str, Any], threat_type: str, severity: str, confidence: Optional[float], summary: str, matched_patterns: Optional[str], source_file: Optional[str], line_number: Optional[int], decision_trace: Dict[str, Any]) -> Detection:
    title, description = (f"{threat_type} Detected", "Suspicious activity detected.")

    return Detection(
        created_at=datetime.utcnow(),
        threat_type=threat_type,
        severity=severity,
        confidence=confidence,
        title=title,
        description=description,
        evidence=event.get("request") or json.dumps(event.get("raw", {})),
        matched_patterns=matched_patterns,
        mitigation=None,
        source_ip=(event.get("raw") or {}).get("client_ip"),
        target_ip=(event.get("raw") or {}).get("forwarded_ip"),
        hostname=(event.get("raw") or {}).get("host"),
        username=(event.get("raw") or {}).get("auth_user"),
        event_type="security",
        attack_vector=decision_trace.get("owasp") or decision_trace.get("mitre"),
        impact_assessment=summary,
        method=event.get("method"),
        status=int(event.get("status") or 0) if str(event.get("status") or "").isdigit() else None,
        url=event.get("url"),
        query=event.get("query"),
        user_agent=event.get("user_agent"),
        raw_payload=json.dumps(event.get("raw", {})),
        source_file=source_file,
        line_number=line_number,
        decision_trace=json.dumps(decision_trace),
    )


def analyze_event(raw_event: Dict[str, Any], fewshot_examples: Optional[List[Dict[str, Any]]] = None, anomaly_threshold: float = 0.65):
    rs = get_effective_settings()
    client = LlmClient(
        rs.get("ollama_endpoint") or settings.llm_endpoint,
        rs.get("ollama_model") or settings.llm_model,
    )
    llm_labels = list_threat_names() + [BENIGN_LABEL]
    scorer = AnomalyScorer()
    event = normalize_event(raw_event)
    rule_matches = match_rules({
        "url": event.get("url"),
        "request": event.get("request"),
        "query": event.get("query"),
        "user_agent": event.get("user_agent"),
    })
    anomaly = scorer.score({
        "source_ip": (event.get("raw") or {}).get("client_ip"),
        "url": event.get("url"),
        "method": event.get("method"),
        "status": event.get("status") or 0,
        "query": event.get("query"),
    })

    decision_trace = {
        "rules": rule_matches,
        "anomaly": anomaly,
    }

    if rule_matches:
        rule = rule_matches[0]
        det = build_detection(
            event,
            rule["threat_type"],
            rule["severity"],
            0.85,
            f"Rule matched: {rule['rule_id']}",
            rule.get("evidence"),
            None,
            None,
            {**decision_trace, "owasp": rule["owasp"], "mitre": rule["mitre"], "source": "rule"},
        )
        return event, det, decision_trace

    llm_result = None
    if anomaly["score"] >= anomaly_threshold:
        fewshot = select_fewshot_examples(event, fewshot_examples or [], k=3)
        llm_result = client.classify(event, llm_labels, fewshot=fewshot)

    if llm_result:
        decision_trace["llm"] = llm_result
        threat_type = normalize_threat(llm_result.get("threat_type", ""))
        if threat_type == BENIGN_LABEL:
            return event, None, decision_trace
        severity = llm_result.get("severity") or "Medium"
        conf = llm_result.get("confidence")
        try:
            conf = float(conf)
            if conf > 1:
                conf = conf / 100.0
        except Exception:
            conf = 0.6
        summary = llm_result.get("summary") or "LLM classification"
        det = build_detection(
            event,
            threat_type,
            severity,
            conf,
            summary,
            None,
            None,
            None,
            {**decision_trace, "source": "llm"},
        )
        return event, det, decision_trace

    if anomaly["score"] >= anomaly_threshold:
        det = build_detection(
            event,
            "Anomalous Request Pattern",
            "Medium",
            0.5,
            "Behavioral anomaly detected",
            ", ".join(anomaly.get("reasons") or []),
            None,
            None,
            {**decision_trace, "source": "anomaly"},
        )
        return event, det, decision_trace

    return event, None, decision_trace


def detect_events(events: List[Dict[str, Any]], source_file: Optional[str] = None, fewshot_examples: Optional[List[Dict[str, Any]]] = None, anomaly_threshold: float = 0.65) -> List[Detection]:
    rs = get_effective_settings()
    client = LlmClient(
        rs.get("ollama_endpoint") or settings.llm_endpoint,
        rs.get("ollama_model") or settings.llm_model,
    )
    llm_labels = list_threat_names() + [BENIGN_LABEL]
    scorer = AnomalyScorer()
    detections = []

    for i, raw_event in enumerate(events, start=1):
        event = normalize_event(raw_event)
        rule_matches = match_rules({
            "url": event.get("url"),
            "request": event.get("request"),
            "query": event.get("query"),
            "user_agent": event.get("user_agent"),
        })
        anomaly = scorer.score({
            "source_ip": (event.get("raw") or {}).get("client_ip"),
            "url": event.get("url"),
            "method": event.get("method"),
            "status": event.get("status") or 0,
            "query": event.get("query"),
        })

        decision_trace = {
            "rules": rule_matches,
            "anomaly": anomaly,
        }

        # Rule-first decision
        if rule_matches:
            rule = rule_matches[0]
            det = build_detection(
                event,
                rule["threat_type"],
                rule["severity"],
                0.85,
                f"Rule matched: {rule['rule_id']}",
                rule.get("evidence"),
                source_file,
                i,
                {**decision_trace, "owasp": rule["owasp"], "mitre": rule["mitre"], "source": "rule"},
            )
            detections.append(det)
            continue

        # LLM classification for suspicious or when no rules but anomaly high
        llm_result = None
        if anomaly["score"] >= anomaly_threshold:
            fewshot = select_fewshot_examples(event, fewshot_examples or [], k=3)
            llm_result = client.classify(event, llm_labels, fewshot=fewshot)

        if llm_result:
            decision_trace["llm"] = llm_result
            threat_type = normalize_threat(llm_result.get("threat_type", ""))
            if threat_type == BENIGN_LABEL:
                continue
            severity = llm_result.get("severity") or "Medium"
            conf = llm_result.get("confidence")
            try:
                conf = float(conf)
                if conf > 1:
                    conf = conf / 100.0
            except Exception:
                conf = 0.6
            summary = llm_result.get("summary") or "LLM classification"
            det = build_detection(
                event,
                threat_type,
                severity,
                conf,
                summary,
                None,
                source_file,
                i,
                {**decision_trace, "source": "llm"},
            )
            detections.append(det)
            continue

        # Anomaly-only detection
        if anomaly["score"] >= anomaly_threshold:
            det = build_detection(
                event,
                "Anomalous Request Pattern",
                "Medium",
                0.5,
                "Behavioral anomaly detected",
                ", ".join(anomaly.get("reasons") or []),
                source_file,
                i,
                {**decision_trace, "source": "anomaly"},
            )
            detections.append(det)

    return detections
