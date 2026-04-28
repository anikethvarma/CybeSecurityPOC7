import json
from typing import List, Dict
from collections import defaultdict

from .models import Detection, MemoryExample


def build_input_text(event_json: Dict[str, str]) -> str:
    parts = []
    for key in ("request", "method", "url", "query", "status", "user_agent"):
        val = event_json.get(key)
        if val:
            parts.append(f"{key}={val}")
    return " | ".join(parts)[:2000]


def rebuild_fewshot_file(examples: List[MemoryExample], output_path: str, max_per_threat: int = 20) -> int:
    buckets = defaultdict(list)
    for ex in examples:
        if ex.label == "fp":
            continue
        buckets[ex.threat_type].append(ex)

    out = []
    for threat, items in buckets.items():
        items = sorted(items, key=lambda x: (-x.weight, x.created_at))[:max_per_threat]
        for ex in items:
            event_json = json.loads(ex.event_json)
            out.append({
                "threat_type": ex.threat_type,
                "severity": ex.severity or "Medium",
                "summary": ex.summary or "",
                "input_text": build_input_text(event_json),
            })

    payload = {
        "schema_version": 1,
        "model_type": "llm_fewshot",
        "total_examples": len(out),
        "examples": out,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    return len(out)


def make_memory_example(det: Detection, label: str, weight: float = 1.0) -> MemoryExample:
    event_json = {
        "request": det.evidence or "",
        "method": det.method or "",
        "url": det.url or "",
        "query": det.query or "",
        "status": det.status or "",
        "user_agent": det.user_agent or "",
    }
    return MemoryExample(
        threat_type=det.threat_type or "",
        severity=det.severity or "Medium",
        label=label,
        weight=weight,
        event_json=json.dumps(event_json),
        summary=det.description or det.impact_assessment or "",
        source=det.source_file,
        detection_id=det.id,
    )
