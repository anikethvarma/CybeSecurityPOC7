from typing import Dict, List
from urllib.parse import urlsplit

from .contracts import FeatureVector, NormalizedLog, TemplateMatch


class SecurityFeatureExtractor:
    def extract(self, event: NormalizedLog, template: TemplateMatch) -> FeatureVector:
        normalized_payload = event.as_embedding_json()
        url_value = str(normalized_payload.get("URL") or event.endpoint or "-")
        split_url = urlsplit(url_value if url_value not in {"-", "not-a-log"} else "/")
        query_keys = sorted(event.query_params.keys())
        url_segments = [segment.lower() for segment in split_url.path.split("/") if segment][:6]
        missing_fields = self._missing_regex_fields(normalized_payload)
        ip_profile = [
            str(normalized_payload.get("SrcIP") or event.source_ip or "-"),
            str(normalized_payload.get("DstIP") or "-"),
        ]
        signal_tokens: Dict[str, List[str]] = {
            "method": [str(normalized_payload.get("HTTPMethod") or event.method or "-")],
            "url_segments": url_segments,
            "query_keys": query_keys[:8],
            "field_presence": [field for field in normalized_payload.keys() if str(normalized_payload.get(field) or "").strip() not in {"", "-"}][:10],
            "missing_fields": missing_fields[:10],
            "ip_profile": [value for value in ip_profile if value and value != "-"],
            "service_profile": [str(normalized_payload.get("HostName") or event.service_name or "-"), str(normalized_payload.get("Daemon") or "-")],
        }
        numeric = {
            "url_length": float(len(url_value if url_value != "-" else "")),
            "query_param_count": float(len(query_keys)),
            "missing_field_count": float(len(missing_fields)),
            "path_depth": float(len(url_segments)),
            "status_code": float(self._safe_float(normalized_payload.get("responsecode") or event.status_code)),
            "response_bytes": float(self._safe_float(normalized_payload.get("RXLen"))),
            "duration": float(self._safe_float(normalized_payload.get("TimeTaken"))),
        }
        flags = {
            "is_structured_log": bool(event.is_structured_log),
            "has_query": bool(query_keys),
            "has_domain": str(normalized_payload.get("domain") or "-") not in {"", "-"},
            "has_referer": str(normalized_payload.get("HTTPReferer") or "-") not in {"", "-"},
            "has_user_agent": str(normalized_payload.get("UserAgent") or "-") not in {"", "-"},
        }
        return FeatureVector(
            signal_tokens=signal_tokens,
            numeric_features=numeric,
            flags=flags,
            candidate_threats=[],
            risk_score=0.0,
        )

    def _missing_regex_fields(self, payload: Dict[str, object]) -> List[str]:
        if "LogKind" in payload:
            return ["structured_regex_match"]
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
        return [field for field in regex_fields if str(payload.get(field) or "").strip() in {"", "-"}]

    def _safe_float(self, value: object) -> float:
        try:
            return float(value)
        except Exception:
            return 0.0
