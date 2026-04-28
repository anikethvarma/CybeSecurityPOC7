from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict

from ..settings import settings
from .contracts import NormalizedLog


def _parse_ts(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


class ShortTermMemory:
    def __init__(self, window_seconds: int = settings.recent_window_seconds):
        self.window = timedelta(seconds=window_seconds)
        self.by_ip: Dict[str, Deque[Dict[str, Any]]] = defaultdict(deque)
        self.by_template: Dict[str, Deque[Dict[str, Any]]] = defaultdict(deque)
        self.recent_incidents: Deque[datetime] = deque()

    def summarize(self, event: NormalizedLog, template_hash: str) -> Dict[str, Any]:
        now = _parse_ts(event.timestamp)
        ip_bucket = self.by_ip[event.source_ip]
        template_bucket = self.by_template[template_hash]
        self._prune_bucket(ip_bucket, now)
        self._prune_bucket(template_bucket, now)
        self._prune_incidents(now)

        return {
            "requests_from_ip": len(ip_bucket),
            "templates_for_ip": len({item["template_hash"] for item in ip_bucket}),
            "template_hits": len(template_bucket),
            "auth_failures_from_ip": sum(1 for item in ip_bucket if item["status"] in (401, 403)),
            "recent_threats_from_ip": sum(1 for item in ip_bucket if item.get("threat_type")),
            "recent_incidents": len(self.recent_incidents),
        }

    def record(self, event: NormalizedLog, template_hash: str, threat_type: str = ""):
        now = _parse_ts(event.timestamp)
        record = {
            "ts": now,
            "endpoint": event.endpoint,
            "template_hash": template_hash,
            "status": event.status_code,
            "threat_type": threat_type,
        }
        ip_bucket = self.by_ip[event.source_ip]
        template_bucket = self.by_template[template_hash]
        self._prune_bucket(ip_bucket, now)
        self._prune_bucket(template_bucket, now)
        ip_bucket.append(record)
        template_bucket.append(record)
        if threat_type:
            self.recent_incidents.append(now)
            self._prune_incidents(now)

    def recent_incident_count(self) -> int:
        self._prune_incidents(datetime.now(timezone.utc))
        return len(self.recent_incidents)

    def _prune_bucket(self, bucket: Deque[Dict[str, Any]], now: datetime):
        while bucket and now - bucket[0]["ts"] > self.window:
            bucket.popleft()

    def _prune_incidents(self, now: datetime):
        while self.recent_incidents and now - self.recent_incidents[0] > self.window:
            self.recent_incidents.popleft()
