import sqlite3
from typing import List, Optional, Dict, Any
from pathlib import Path

from .models import Detection
from .settings import settings

DETECTION_SELECT = """
SELECT
  d.id,
  d.created_at,
  d.threat_type,
  d.severity,
  d.confidence,
  d.summary,
  d.evidence_json,
  d.owasp_category,
  d.mitre_technique,
  d.source,
  d.source_file,
  e.line_number,
  e.url,
  e.method,
  e.query,
  e.status,
  e.user_agent,
  e.ip_hash,
  e.raw_payload,
  e.timestamp
FROM detections d
JOIN events e ON e.id = d.event_id
ORDER BY d.created_at DESC
LIMIT ?
"""


def map_row(row: sqlite3.Row) -> Detection:
    evidence_json = row["evidence_json"] or "{}"
    # Basic mapping; evidence/matched_patterns will be kept simple for UI list.
    return Detection(
        id=row["id"],
        created_at=row["created_at"],
        threat_type=row["threat_type"],
        severity=row["severity"],
        confidence=row["confidence"],
        title=row["summary"] or row["threat_type"],
        description=row["summary"],
        evidence=evidence_json,
        matched_patterns=None,
        mitigation=None,
        source_ip=row["ip_hash"],
        target_ip=None,
        hostname=None,
        username=None,
        event_type="security",
        attack_vector=row["owasp_category"],
        impact_assessment=row["mitre_technique"],
        method=row["method"],
        status=row["status"],
        url=row["url"],
        query=row["query"],
        user_agent=row["user_agent"],
        raw_payload=row["raw_payload"],
        source_file=row["source_file"],
        line_number=row["line_number"],
    )


def list_detections(limit: int = 200, threat_type: Optional[str] = None, severity: Optional[str] = None) -> List[Detection]:
    path = Path(settings.detection_db_path)
    if not path.exists():
        return []

    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    base_sql = DETECTION_SELECT.replace("LIMIT ?", "")
    params = []
    where = []
    if threat_type:
        where.append("d.threat_type = ?")
        params.append(threat_type)
    if severity:
        where.append("d.severity = ?")
        params.append(severity)

    sql = base_sql
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY d.created_at DESC LIMIT ?"
    params.append(limit)

    cur.execute(sql, params)
    rows = cur.fetchall()
    conn.close()
    return [map_row(r) for r in rows]
