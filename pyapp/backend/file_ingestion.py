import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .schemas import IngestLogPayload

SUPPORTED_EXTENSIONS = {".csv", ".json", ".jsonl", ".log", ".txt"}
KNOWN_FIELDS = {
    "raw",
    "raw_log",
    "logevent",
    "message",
    "event",
    "timestamp",
    "source_ip",
    "ip",
    "client_ip",
    "endpoint",
    "url",
    "path",
    "uri",
    "method",
    "query",
    "query_string",
    "payload",
    "body",
    "status",
    "status_code",
    "user_agent",
    "service_name",
    "headers",
    "metadata",
}


def load_ingest_payloads_from_path(path: Path) -> List[IngestLogPayload]:
    content = path.read_text(encoding="utf-8", errors="ignore")
    return load_ingest_payloads_from_text(path.name, content)


def load_ingest_payloads_from_text(source_name: str, content: str) -> List[IngestLogPayload]:
    suffix = Path(source_name).suffix.lower()
    if suffix == ".json":
        return _payloads_from_json_document(source_name, content)
    if suffix == ".jsonl":
        return _payloads_from_json_lines(source_name, content)
    if suffix == ".csv":
        return _payloads_from_csv(source_name, content)
    return _payloads_from_raw_lines(source_name, content.splitlines())


def _payloads_from_raw_lines(source_name: str, lines: Iterable[str]) -> List[IngestLogPayload]:
    payloads: List[IngestLogPayload] = []
    for line_number, line in enumerate(lines, start=1):
        raw = str(line).strip()
        if not raw:
            continue
        payloads.append(_raw_payload(source_name, line_number, raw))
    return payloads


def _payloads_from_json_document(source_name: str, content: str) -> List[IngestLogPayload]:
    if not content.strip():
        return []
    parsed = json.loads(content)
    if isinstance(parsed, dict) and isinstance(parsed.get("logs"), list):
        items = parsed.get("logs") or []
    elif isinstance(parsed, list):
        items = parsed
    else:
        items = [parsed]
    return _payloads_from_items(source_name, items)


def _payloads_from_json_lines(source_name: str, content: str) -> List[IngestLogPayload]:
    items: List[Any] = []
    for line in content.splitlines():
        row = line.strip()
        if not row:
            continue
        items.append(json.loads(row))
    return _payloads_from_items(source_name, items)


def _payloads_from_items(source_name: str, items: Iterable[Any]) -> List[IngestLogPayload]:
    payloads: List[IngestLogPayload] = []
    for line_number, item in enumerate(items, start=1):
        if isinstance(item, str):
            raw = item.strip()
            if raw:
                payloads.append(_raw_payload(source_name, line_number, raw))
            continue
        if isinstance(item, dict):
            payloads.append(_payload_from_mapping(source_name, line_number, item))
            continue
        raw = str(item).strip()
        if raw:
            payloads.append(_raw_payload(source_name, line_number, raw))
    return payloads


def _payloads_from_csv(source_name: str, content: str) -> List[IngestLogPayload]:
    if not content.strip():
        return []

    sample = content[:4096]
    first_row: List[str] = []
    try:
        first_row = next(csv.reader(io.StringIO(content)), [])
    except Exception:
        first_row = []
    normalized_first_row = [_normalize_key(field) for field in first_row if field]
    has_header = False
    try:
        has_header = csv.Sniffer().has_header(sample)
    except csv.Error:
        has_header = False

    if has_header or (set(normalized_first_row) & KNOWN_FIELDS):
        dict_reader = csv.DictReader(io.StringIO(content))
        headers = [_normalize_key(field) for field in (dict_reader.fieldnames or []) if field]
        if set(headers) & KNOWN_FIELDS:
            payloads: List[IngestLogPayload] = []
            for line_number, row in enumerate(dict_reader, start=2):
                normalized = {_normalize_key(key): value for key, value in row.items() if key}
                payloads.append(_payload_from_mapping(source_name, line_number, normalized))
            return payloads

    reader = csv.reader(io.StringIO(content))
    payloads: List[IngestLogPayload] = []
    for line_number, row in enumerate(reader, start=1):
        raw = ",".join(cell for cell in row if str(cell).strip()).strip()
        if not raw:
            continue
        payloads.append(_raw_payload(source_name, line_number, raw))
    return payloads


def _payload_from_mapping(source_name: str, line_number: int, mapping: Dict[str, Any]) -> IngestLogPayload:
    normalized = {_normalize_key(key): value for key, value in mapping.items()}
    metadata = _coerce_json_dict(_pick(normalized, "metadata"))
    metadata.setdefault("source_file", source_name)
    metadata.setdefault("source_line", line_number)

    return IngestLogPayload(
        raw=_string_or_none(_pick(normalized, "raw", "raw_log", "logevent", "message", "event")),
        timestamp=_string_or_none(_pick(normalized, "timestamp", "time", "@timestamp")),
        source_ip=_string_or_none(_pick(normalized, "source_ip", "ip", "client_ip", "src_ip")),
        endpoint=_string_or_none(_pick(normalized, "endpoint", "url", "path", "uri")),
        method=_string_or_none(_pick(normalized, "method", "http_method")),
        query_string=_string_or_none(_pick(normalized, "query_string", "query")),
        payload=_string_or_none(_pick(normalized, "payload", "body", "request_body")),
        status_code=_safe_int(_pick(normalized, "status_code", "status", "http_status")),
        user_agent=_string_or_none(_pick(normalized, "user_agent", "useragent", "agent")),
        service_name=_string_or_none(_pick(normalized, "service_name", "service", "host", "hostname")),
        headers=_coerce_json_dict(_pick(normalized, "headers")),
        metadata=metadata,
    )


def _raw_payload(source_name: str, line_number: int, raw: str) -> IngestLogPayload:
    return IngestLogPayload(
        raw=raw,
        metadata={"source_file": source_name, "source_line": line_number},
    )


def _attach_run_identity(logs: List[IngestLogPayload], run_id: Optional[int], run_key: Optional[str], source_file: str) -> None:
    for line_number, payload in enumerate(logs, start=1):
        metadata = dict(payload.metadata or {})
        metadata["source_file"] = source_file
        metadata["source_line"] = metadata.get("source_line") or line_number
        if run_id is not None:
            metadata["run_id"] = run_id
        if run_key:
            metadata["run_key"] = run_key
        payload.metadata = metadata


def _pick(mapping: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        return value
    return None


def _normalize_key(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _coerce_json_dict(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return {str(key): item for key, item in value.items()}
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return {str(key): item for key, item in parsed.items()}
        except Exception:
            return {}
    return {}


def _string_or_none(value: Any) -> Optional[str]:
    if value is None:
        return None
    output = str(value).strip()
    return output or None


def _safe_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except Exception:
        return None
