import re
from typing import Dict, Optional

REGEX_FIELD_NAMES = [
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
]

PRIMARY_SECURITY_HTTP_RE = re.compile(
    r"^<\d+>\w+[\s\d:]+(?P<HostName>\S+)\s(?P<Daemon>[\w\-\d\[\]]+):?\s"
    r"(?P<DstIP>[\d.]+|-)\s(?P<SrcIP>[\d.]+|-)"
    r"(?:,\s[\d.]+,\s[\d.]+|,\s+[\d.]+|)(?:[\s-]+)"
    r"(?P<UserID>[\d-]+)\s+"
    r"(?:(?P<domain>[a-zA-Z\-.]+)|(?:\d+\.){3}\d+|-|)\s*"
    r".*?\[(?P<SystemTStamp>\d{2}[^\]]+)\]\s+"
    r"\"?(?P<HTTPMethod>\w+)\s(?P<URL>\S+).*?\"?\s"
    r"(?P<responsecode>\d+)\s(?P<RXLen>\d+|-)"
    r"(?:\s+(?P<TimeTaken>\d+|-))?"
    r"(?:\s+(?:\d+|-))?"
    r"(?:\s+\"?(?P<HTTPReferer>\S+|-)\"?\s+\"?(?P<UserAgent>.*)\"?)?\s*$",
    re.IGNORECASE,
)

STRICT_SYSLOG_HTTP_RE = re.compile(
    r"^<\d+>\s*"
    r"(?:\w{3}|\w+)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+"
    r"(?P<HostName>\S+)\s+"
    r"(?P<Daemon>[\w\-\d\[\]]+):\s+"
    r"(?P<DstIP>[\d.:]+|-)\s+"
    r"(?P<SrcIP>[\d.:]+|-)\s+"
    r"(?P<UserID>[\d-]+)\s+"
    r"(?P<domain>\S+|-)\s*"
    r"(?:(?:-+|\"\s*-\s*\")\s*)?"
    r"\[(?P<SystemTStamp>[^\]]+)\]\s+"
    r"\"?(?P<HTTPMethod>\w+)\s+(?P<URL>.+?)\s+HTTP/[0-9.]+\"?\s+"
    r"(?P<responsecode>\d+|-)\s+(?P<RXLen>\d+|-)"
    r"(?:\s+(?P<TimeTaken>\d+|-))?"
    r"(?:\s+(?:\d+|-))?"
    r"(?:\s+\"?(?P<HTTPReferer>[^\"]*|-)\"?\s+\"?(?P<UserAgent>.*)\"?)?\s*$",
    re.IGNORECASE,
)

ALT_SECURITY_HTTP_RE = re.compile(
    r"^<\d+>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<HostName>\S+)\s"
    r"(?P<Daemon>[\w\-\d\[\]]+):\s(?P<DstIP>[\d.:]+|-)\s(?P<SrcIP>[\d.]+|-)"
    r"(?:,\s[\d.]+|\s,:\s*|\s,\S|\:\S+|\s,[\d.]+|,[\d.]+|\s,\s[\d.:]+|(?:\d+\.)+\S*\s|[,%\d]|\s)*\s"
    r"(?:(?P<domain>\S+|-)\s)?(?P<UserID>\d+|-)\s[^a-zA-Z]*?"
    r"\[(?P<SystemTStamp>\d{2}[^\]]+)\]\s+"
    r"\"?(?P<HTTPMethod>\w+)\s(?P<URL>\S+).*?\s"
    r"(?P<responsecode>\d+)\s(?P<RXLen>\d+|-)"
    r"(?:\s+(?P<TimeTaken>\d+|-))?"
    r"(?:\s+(?:\d+|-))?"
    r"(?:\s+\"?(?P<HTTPReferer>\S*|-)\"?\s+\"?(?P<UserAgent>.*)\"?)?\s*$",
    re.IGNORECASE,
)

REQUEST_RE = re.compile(r'"(?P<request>[A-Z]+\s+.+?\s+HTTP/[0-9.]+)"')
REQUEST_LINE_RE = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<url>.+?)(?:\s+HTTP/(?P<version>[0-9.]+))?$")
MONTHS = {
    "Jan": "01",
    "Feb": "02",
    "Mar": "03",
    "Apr": "04",
    "May": "05",
    "Jun": "06",
    "Jul": "07",
    "Aug": "08",
    "Sep": "09",
    "Oct": "10",
    "Nov": "11",
    "Dec": "12",
}


def _normalize_escaped_quotes(line: str) -> str:
    return (line or "").replace('\\"', '"').strip()


def _clean(value: Optional[str], default: str = "-") -> str:
    if value is None:
        return default
    text = str(value).strip().strip('"').strip()
    if re.fullmatch(r"-+", text):
        return "-"
    return text if text else default


def _normalize_log_timestamp(value: str) -> str:
    text = _clean(value)
    if text == "-":
        return "-"
    apache_match = re.match(r"^(\d{1,2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-]\d{4}))?$", text)
    if apache_match:
        day, month, year, hh, mm, ss, tz = apache_match.groups()
        month_value = MONTHS.get(month, month)
        if tz:
            tz = f"{tz[:3]}:{tz[3:]}"
            return f"{year}-{month_value}-{day.zfill(2)}T{hh}:{mm}:{ss}{tz}"
        return f"{year}-{month_value}-{day.zfill(2)}T{hh}:{mm}:{ss}"
    return text


def parse_request_line(request: str) -> Dict[str, str]:
    text = _clean(request, default="")
    if not text:
        return {"method": "", "url": "", "http_version": ""}
    match = REQUEST_LINE_RE.match(text)
    if not match:
        return {"method": "", "url": text, "http_version": ""}
    return {
        "method": _clean(match.group("method"), default=""),
        "url": _clean(match.group("url"), default=""),
        "http_version": _clean(match.group("version"), default=""),
    }


def _extract_request_parts(line: str, groups: Dict[str, str]) -> Dict[str, str]:
    request_match = REQUEST_RE.search(line)
    request = _clean(request_match.group("request"), default="") if request_match else ""
    request_parts = parse_request_line(request)
    if request_parts["method"]:
        groups["HTTPMethod"] = request_parts["method"]
    url_value = request_parts["url"] or groups.get("URL") or "-"
    url_value = re.sub(r"\s+HTTP/[0-9.]+\\?$", "", url_value).strip()
    groups["URL"] = _clean(url_value)
    return request_parts


def _structured_payload(groups: Dict[str, str], variant: str, raw_line: str) -> Dict[str, str]:
    payload = {field: _clean(groups.get(field)) for field in REGEX_FIELD_NAMES}
    payload["SystemTStamp"] = _normalize_log_timestamp(payload.get("SystemTStamp", "-"))
    payload["parsed"] = "true"
    payload["is_structured_log"] = "true"
    payload["parser_variant"] = variant
    payload["raw"] = raw_line
    return payload


def _try_pattern(line: str, pattern: re.Pattern[str], variant: str) -> Optional[Dict[str, str]]:
    match = pattern.match(line)
    if not match:
        return None
    groups = {field: _clean(value) for field, value in match.groupdict().items()}
    _extract_request_parts(line, groups)
    return _structured_payload(groups, variant, line)


def decode_raw_log(line: str) -> Dict[str, str]:
    raw_line = _normalize_escaped_quotes(line)
    if not raw_line:
        return {"raw": "", "parsed": "false", "is_structured_log": "false", "LogKind": "not-a-log"}

    for variant, pattern in (
        ("strict-http-syslog", STRICT_SYSLOG_HTTP_RE),
        ("primary-http-syslog", PRIMARY_SECURITY_HTTP_RE),
        ("alternate-http-syslog", ALT_SECURITY_HTTP_RE),
    ):
        payload = _try_pattern(raw_line, pattern, variant)
        if payload:
            return payload

    return {
        "raw": raw_line,
        "parsed": "false",
        "is_structured_log": "false",
        "LogKind": "not-a-log",
    }
