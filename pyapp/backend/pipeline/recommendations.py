from typing import Dict


def _severity_from_name(threat_type: str) -> str:
    text = str(threat_type or "").lower()
    if any(token in text for token in ("remote code execution", "rce", "command injection", "ssrf", "sql injection", "blind sql")):
        return "Critical"
    if any(token in text for token in ("xss", "traversal", "file inclusion", "authentication", "idor", "secrets", "credential")):
        return "High"
    if text:
        return "Medium"
    return "Low"


def get_guidance(threat_type: str) -> Dict[str, str]:
    normalized = str(threat_type or "").strip()
    if not normalized:
        return {
            "severity": "Low",
            "explanation": "The log did not produce a confirmed threat classification.",
            "action": "Keep monitoring the log family and review similar historical requests when new evidence appears.",
        }
    return {
        "severity": _severity_from_name(normalized),
        "explanation": f"The request matched the catalog logic or autonomous agent analysis for `{normalized}`.",
        "action": "Inspect the request URL, confirm the stored regex boundary, and review related historical requests for the same threat family.",
    }
