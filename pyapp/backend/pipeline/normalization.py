import json
from typing import Any, Dict
from urllib.parse import parse_qs, urlsplit

from ..log_parser import decode_raw_log
from ..schemas import IngestLogPayload
from .contracts import NormalizedLog


def _coerce_int(value: Any) -> int:
    try:
        return int(value)
    except Exception:
        return 0


class LogNormalizer:
    def normalize(self, payload: IngestLogPayload) -> NormalizedLog:
        data = payload.model_dump() if hasattr(payload, "model_dump") else dict(payload)
        raw = str(data.get("raw") or "").strip()
        decoded = decode_raw_log(raw) if raw else {}
        structured_fields = {
            key: str(decoded.get(key) or "-")
            for key in (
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
            if key in decoded
        }
        is_structured_log = str(decoded.get("is_structured_log") or "").lower() == "true"

        raw_url = str(data.get("endpoint") or structured_fields.get("URL") or "/")
        split_url = urlsplit(raw_url)
        query_string = str(data.get("query_string") or split_url.query or "")
        query_params = {key: ",".join(values) for key, values in parse_qs(query_string, keep_blank_values=True).items()}
        headers = {str(key).lower(): str(value) for key, value in (data.get("headers") or {}).items()}
        payload_text = str(data.get("payload") or "")
        source_ip = str(
            data.get("source_ip")
            or (structured_fields.get("SrcIP") if structured_fields.get("SrcIP") not in {None, "-", ""} else None)
            or (structured_fields.get("DstIP") if structured_fields.get("DstIP") not in {None, "-", ""} else None)
            or headers.get("x-forwarded-for")
            or "unknown"
        )
        method = str(data.get("method") or structured_fields.get("HTTPMethod") or ("RAW" if not is_structured_log else "GET")).upper()
        endpoint = str(split_url.path or raw_url or ("not-a-log" if not is_structured_log else "/"))
        timestamp_source = "log"
        if data.get("timestamp"):
            timestamp = str(data.get("timestamp"))
            timestamp_source = "payload"
        else:
            timestamp = str(structured_fields.get("SystemTStamp") or "-")
        request_line = str(f"{method} {raw_url}".strip()) if is_structured_log else raw
        service_name = str(
            data.get("service_name")
            or structured_fields.get("HostName")
            or headers.get("host")
            or "unknown"
        )
        user_agent = str(data.get("user_agent") or structured_fields.get("UserAgent") or headers.get("user-agent") or "-")
        metadata: Dict[str, Any] = dict(data.get("metadata") or {})
        metadata.setdefault("timestamp_source", timestamp_source)
        if decoded:
            metadata.setdefault("decoded", decoded)
        metadata["is_structured_log"] = is_structured_log

        if not raw:
            raw = json.dumps(
                {
                    "source_ip": source_ip,
                    "method": method,
                    "endpoint": endpoint,
                    "query_string": query_string,
                    "status_code": _coerce_int(data.get("status_code")),
                },
                separators=(",", ":"),
            )

        return NormalizedLog(
            timestamp=timestamp,
            source_ip=source_ip,
            endpoint=endpoint,
            method=method,
            query_string=query_string,
            payload=payload_text,
            status_code=_coerce_int(data.get("status_code") or structured_fields.get("responsecode")),
            user_agent=user_agent,
            service_name=service_name,
            request_line=request_line,
            raw=raw,
            headers=headers,
            metadata=metadata,
            query_params=query_params,
            structured_fields={key: str(value or "-") for key, value in structured_fields.items()},
            is_structured_log=is_structured_log,
        )
