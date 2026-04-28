import hashlib
import json
import re
from collections import OrderedDict
from typing import Dict, List

from ..settings import settings
from .contracts import NormalizedLog, TemplateMatch

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
INT_RE = re.compile(r"^\d+$")
HEX_RE = re.compile(r"^[0-9a-f]{8,}$", re.I)
BLOB_RE = re.compile(r"^[A-Za-z0-9+/=_-]{20,}$")
SUSPICIOUS_MARKERS = (
    "../",
    "..\\",
    "<script",
    "javascript:",
    "onerror=",
    "onload=",
    "%3c",
    "%2e%2e",
    "${",
    "{{",
    ";",
    "|",
    "$(",
    "union",
    "select",
    "sleep(",
    "/etc/passwd",
    "169.254.169.254",
)


class TemplateExtractor:
    def __init__(self, max_size: int = settings.pattern_cache_size):
        self.max_size = max_size
        self.cache: "OrderedDict[str, TemplateMatch]" = OrderedDict()
        self.cache_hits = 0

    def extract(self, event: NormalizedLog) -> TemplateMatch:
        normalized_query = self._normalize_query(event.query_params)
        normalized_payload = self._normalize_payload(event.payload)
        path_tokens = [self._placeholder_for_token(token) for token in event.endpoint.split("/") if token]
        method = event.method or "GET"
        path = "/" + "/".join(path_tokens)
        basis = f"{method} {path}"
        if normalized_query:
            basis += f"?{normalized_query}"
        if normalized_payload:
            basis += f" body:{normalized_payload}"
        if event.status_code:
            basis += f" status:{event.status_code}"

        cached = self.cache.get(basis)
        if cached:
            self.cache.move_to_end(basis)
            self.cache_hits += 1
            return TemplateMatch(
                template_hash=cached.template_hash,
                template_text=cached.template_text,
                tokens=list(cached.tokens),
                cache_hit=True,
            )

        tokens = [token for token in re.findall(r"<[^>]+>", basis)]
        template = TemplateMatch(
            template_hash=hashlib.sha1(basis.encode("utf-8")).hexdigest(),
            template_text=basis,
            tokens=tokens,
            cache_hit=False,
        )
        self.cache[basis] = template
        if len(self.cache) > self.max_size:
            self.cache.popitem(last=False)
        return template

    def _normalize_query(self, query_params: Dict[str, str]) -> str:
        parts: List[str] = []
        for key in sorted(query_params.keys()):
            parts.append(f"{key}={self._placeholder_for_token(query_params[key])}")
        return "&".join(parts)

    def _normalize_payload(self, payload: str) -> str:
        payload = (payload or "").strip()
        if not payload:
            return ""
        if len(payload) > 400:
            payload = payload[:400]
        try:
            obj = json.loads(payload)
        except Exception:
            return self._placeholder_for_token(payload)
        if isinstance(obj, dict):
            items = [f"{key}={self._placeholder_for_token(str(value))}" for key, value in sorted(obj.items())]
            return ",".join(items)
        if isinstance(obj, list):
            values = [self._placeholder_for_token(str(item)) for item in obj[:10]]
            return "[" + ",".join(values) + "]"
        return self._placeholder_for_token(str(obj))

    def _placeholder_for_token(self, value: str) -> str:
        token = (value or "").strip()
        if not token:
            return "<EMPTY>"
        lowered = token.lower()
        if any(marker in lowered for marker in SUSPICIOUS_MARKERS):
            return lowered
        if IP_RE.fullmatch(token):
            return "<IP>"
        if UUID_RE.fullmatch(token):
            return "<UUID>"
        if INT_RE.fullmatch(token):
            return "<NUM>"
        if HEX_RE.fullmatch(token):
            return "<HEX>"
        if BLOB_RE.fullmatch(token):
            return "<TOKEN>"
        if len(token) > 48 and token.isalnum():
            return "<TEXT>"
        return lowered
