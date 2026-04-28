import json
from typing import Any, Dict, List, Optional

import httpx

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


class OllamaReasoner:
    def __init__(self, endpoint: str, model: str, timeout_s: int = settings.llm_timeout_s):
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s

    def configure(self, endpoint: str, model: str):
        self.endpoint = endpoint.rstrip("/")
        self.model = model

    async def classify(self, payload: Dict[str, Any], taxonomy: Optional[List[str]] = None) -> Optional[Dict[str, Any]]:
        allowed = [str(item).strip() for item in (taxonomy or []) if str(item).strip()]
        if not allowed:
            return None
        prompt = "\n".join(
            [
                "You classify structured cybersecurity logs from normalized JSON only.",
                "Never use raw log text because it is not provided.",
                f"Choose one primary threat_type from: {', '.join(allowed)}",
                "If multiple threats apply, keep the most important one as threat_type and return the full set in threat_types.",
                "Use the memory context, regex-pattern evidence, anomaly notes, and nearest similar logs when available.",
                "Return JSON only with keys: threat_type, threat_types, confidence, severity, explanation, recommended_action.",
                f"Input JSON: {json.dumps(payload, separators=(',', ':'))}",
            ]
        )
        request = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0},
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as client:
                response = await client.post(f"{self.endpoint}/api/generate", json=request)
            if response.status_code != 200:
                return None
            content = response.json().get("response", "")
            parsed = _extract_json_blob(content)
            if not isinstance(parsed, dict):
                return None
            threat_type = str(parsed.get("threat_type") or "").strip()
            if threat_type not in allowed:
                for candidate in allowed:
                    if candidate.lower() in threat_type.lower() or threat_type.lower() in candidate.lower():
                        threat_type = candidate
                        break
            if threat_type not in allowed:
                return None
            parsed["threat_type"] = threat_type
            raw_threat_types = parsed.get("threat_types")
            if isinstance(raw_threat_types, list):
                normalized_threat_types = []
                seen = set()
                for item in raw_threat_types:
                    text = str(item or "").strip()
                    if not text:
                        continue
                    matched = None
                    for candidate in allowed:
                        if candidate == text or candidate.lower() in text.lower() or text.lower() in candidate.lower():
                            matched = candidate
                            break
                    if matched and matched not in seen:
                        seen.add(matched)
                        normalized_threat_types.append(matched)
            else:
                normalized_threat_types = []
            if threat_type not in normalized_threat_types:
                normalized_threat_types.insert(0, threat_type)
            parsed["threat_types"] = normalized_threat_types
            return parsed
        except Exception:
            return None
