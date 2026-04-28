import json
import re
from typing import Any, Dict, Optional, List
import httpx


def extract_json(text: str) -> Optional[Dict[str, Any]]:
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
            return json.loads(text[start:end + 1])
        except Exception:
            return None
    return None


def tokenize(text: str) -> List[str]:
    out = []
    for tok in re.split(r"[^a-zA-Z0-9_./:-]+", (text or "").lower()):
        if len(tok) >= 2:
            out.append(tok)
    return out


def overlap_score(a: List[str], b: List[str]) -> float:
    if not a or not b:
        return 0.0
    sa = set(a)
    sb = set(b)
    inter = len(sa.intersection(sb))
    return inter / max(1.0, (len(sa) * len(sb)) ** 0.5)


def select_fewshot_examples(event: Dict[str, Any], examples: List[Dict[str, Any]], k: int = 3) -> List[Dict[str, Any]]:
    if not examples:
        return []
    query_text = " ".join([str(event.get(k) or "") for k in ("request", "method", "url", "query", "status")])
    query_tokens = tokenize(query_text)
    scored = []
    for ex in examples:
        tokens = tokenize(ex.get("input_text", ""))
        scored.append((overlap_score(query_tokens, tokens), ex))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [ex for score, ex in scored[:k] if score > 0]


class LlmClient:
    def __init__(self, endpoint: str, model: str, timeout_s: int = 20):
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s

    def _build_prompt(self, event: Dict[str, Any], threat_list, fewshot: Optional[List[Dict[str, Any]]]):
        lines = [
            "You are a cybersecurity analyst.",
            "Classify the event into one of these threat types:",
            ", ".join(threat_list),
            "Return ONLY JSON with keys: threat_type, severity, mitre_technique, confidence, summary.",
        ]

        if fewshot:
            lines.append("Use these labeled examples as guidance:")
            for i, ex in enumerate(fewshot, start=1):
                lines.append(f"Example {i} input: {ex.get('input_text','')}")
                output_obj = {
                    "threat_type": ex.get("threat_type", ""),
                    "severity": ex.get("severity", "Medium"),
                    "mitre_technique": ex.get("mitre_technique", ""),
                    "confidence": ex.get("confidence", 0.85),
                    "summary": ex.get("summary", ""),
                }
                lines.append(f"Example {i} output: {json.dumps(output_obj)}")

        lines.append(f"Event: {json.dumps(event)}")
        return "\n".join(lines)

    def classify(self, event: Dict[str, Any], threat_list, fewshot: Optional[List[Dict[str, Any]]] = None) -> Optional[Dict[str, Any]]:
        prompt = self._build_prompt(event, threat_list, fewshot)

        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.1},
        }

        try:
            with httpx.Client(timeout=self.timeout_s) as client:
                resp = client.post(f"{self.endpoint}/api/generate", json=payload)
                if resp.status_code != 200:
                    return None
                data = resp.json()
                content = data.get("response") or data.get("message", {}).get("content", "")
                parsed = extract_json(content)
                if not isinstance(parsed, dict):
                    return None
                return parsed
        except Exception:
            return None
