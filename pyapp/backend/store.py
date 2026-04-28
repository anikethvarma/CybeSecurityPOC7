import json
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy import func, or_
from sqlmodel import select

from .models import (
    AgentChangeLog,
    AgentRun,
    AnalystAgentTask,
    AnalystFeedbackRecord,
    BaselineProfile,
    Detection,
    Event,
    FieldGateProfile,
    FieldWeightProfile,
    Feedback,
    MemoryExample,
    PatternTemplate,
    ThreatRule,
    ThreatRuleVersion,
    ThreatTaxonomy,
)


class DetectionStore:
    def __init__(self, session):
        self.session = session

    def add_detection(self, data: Detection) -> Detection:
        self.session.add(data)
        self.session.commit()
        self.session.refresh(data)
        return data

    def list_detections(
        self,
        limit: int = 200,
        threat_type: Optional[str] = None,
        severity: Optional[str] = None,
        source_ip: Optional[str] = None,
        endpoint: Optional[str] = None,
        source_file: Optional[str] = None,
        run_id: Optional[int] = None,
    ) -> List[Detection]:
        stmt = select(Detection)
        if threat_type:
            stmt = stmt.where(Detection.threat_type == threat_type)
        if severity:
            stmt = stmt.where(Detection.severity == severity)
        if source_ip:
            stmt = stmt.where(Detection.source_ip == source_ip)
        if endpoint:
            stmt = stmt.where(Detection.url.contains(endpoint))
        if source_file:
            stmt = stmt.where(Detection.source_file == source_file)
        if run_id is not None:
            stmt = stmt.where(Detection.run_id == run_id)
        stmt = stmt.order_by(Detection.created_at.desc())
        detections = self.session.exec(stmt).all()
        return self._filter_feedback_suppressed(detections)[:limit]

    def get(self, detection_id: int) -> Optional[Detection]:
        return self.session.get(Detection, detection_id)

    def _filter_feedback_suppressed(self, detections: List[Detection]) -> List[Detection]:
        detection_ids = [item.id for item in detections if item.id is not None]
        if not detection_ids:
            return detections

        latest_feedback = FeedbackStore(self.session).latest_map(detection_ids)
        return [item for item in detections if (latest_feedback.get(item.id).label if latest_feedback.get(item.id) else None) != "fp"]


class FeedbackStore:
    def __init__(self, session):
        self.session = session

    def add_feedback(self, fb: Feedback) -> Feedback:
        self.session.add(fb)
        self.session.commit()
        self.session.refresh(fb)
        return fb

    def list_for_detection(self, detection_id: int) -> List[Feedback]:
        stmt = select(Feedback).where(Feedback.detection_id == detection_id).order_by(Feedback.created_at.desc())
        return self.session.exec(stmt).all()

    def latest_map(self, detection_ids: List[int]) -> Dict[int, Feedback]:
        if not detection_ids:
            return {}
        stmt = (
            select(Feedback)
            .where(Feedback.detection_id.in_(detection_ids))
            .order_by(Feedback.detection_id, Feedback.created_at.desc(), Feedback.id.desc())
        )
        latest: Dict[int, Feedback] = {}
        for item in self.session.exec(stmt).all():
            latest.setdefault(item.detection_id, item)
        return latest


class MemoryStore:
    def __init__(self, session):
        self.session = session

    def add_example(self, ex: MemoryExample) -> MemoryExample:
        self.session.add(ex)
        self.session.commit()
        self.session.refresh(ex)
        return ex

    def list_examples(self, limit: int = 200) -> List[MemoryExample]:
        stmt = select(MemoryExample).order_by(MemoryExample.created_at.desc()).limit(limit)
        return self.session.exec(stmt).all()

    def list_by_threat(self, threat_type: str, limit: int = 50) -> List[MemoryExample]:
        stmt = (
            select(MemoryExample)
            .where(MemoryExample.threat_type == threat_type)
            .order_by(MemoryExample.created_at.desc())
            .limit(limit)
        )
        return self.session.exec(stmt).all()


class AgentRunStore:
    def __init__(self, session):
        self.session = session

    def start(self, run: AgentRun) -> AgentRun:
        self.session.add(run)
        self.session.commit()
        self.session.refresh(run)
        return run

    def get(self, run_id: int) -> Optional[AgentRun]:
        return self.session.get(AgentRun, run_id)

    def finish(self, run: AgentRun) -> AgentRun:
        run.finished_at = run.finished_at or datetime.utcnow()
        self.session.add(run)
        self.session.commit()
        self.session.refresh(run)
        return run

    def list_runs(self, limit: int = 50, include_processing: bool = False) -> List[AgentRun]:
        stmt = select(AgentRun)
        if not include_processing:
            stmt = stmt.where(AgentRun.status != "running")
        stmt = stmt.order_by(AgentRun.started_at.desc()).limit(limit)
        return self.session.exec(stmt).all()


class EventStore:
    def __init__(self, session):
        self.session = session

    def add_event(self, evt: Event) -> Event:
        self.session.add(evt)
        self.session.commit()
        self.session.refresh(evt)
        return evt

    def get(self, event_id: int) -> Optional[Event]:
        return self.session.get(Event, event_id)

    def get_by_detection(self, detection_id: int) -> Optional[Event]:
        stmt = select(Event).where(Event.detection_id == detection_id)
        return self.session.exec(stmt).first()

    def update_event(self, evt: Event) -> Event:
        self.session.add(evt)
        self.session.commit()
        self.session.refresh(evt)
        return evt

    def list_events(
        self,
        limit: int = 400,
        only_threats: Optional[bool] = None,
        only_clean: Optional[bool] = None,
        source_ip: Optional[str] = None,
        endpoint: Optional[str] = None,
        source_file: Optional[str] = None,
        run_id: Optional[int] = None,
    ) -> List[Event]:
        stmt = select(Event)
        if only_threats:
            stmt = stmt.where(Event.is_threat == True)  # noqa: E712
        if only_clean:
            stmt = stmt.where(or_(Event.is_threat == False, Event.is_threat.is_(None)))  # noqa: E712
        if source_ip:
            stmt = stmt.where(Event.source_ip == source_ip)
        if endpoint:
            stmt = stmt.where(Event.url.contains(endpoint))
        if source_file:
            stmt = stmt.where(Event.source_file == source_file)
        if run_id is not None:
            stmt = stmt.where(Event.run_id == run_id)
        stmt = stmt.order_by(Event.created_at.desc()).limit(limit)
        return self.session.exec(stmt).all()

    def list_by_template_hash(self, template_hash: str, limit: int = 100) -> List[Event]:
        stmt = (
            select(Event)
            .where(Event.template_hash == template_hash)
            .order_by(Event.created_at.desc())
            .limit(limit)
        )
        return self.session.exec(stmt).all()

    def list_by_ids(self, event_ids: List[int]) -> List[Event]:
        if not event_ids:
            return []
        stmt = select(Event).where(Event.id.in_(event_ids))
        events = self.session.exec(stmt).all()
        order = {event_id: index for index, event_id in enumerate(event_ids)}
        return sorted(events, key=lambda item: order.get(item.id or -1, 0))

    def list_record_page(
        self,
        page: int = 1,
        page_size: int = 25,
        source_file: Optional[str] = None,
        run_id: Optional[int] = None,
        threat_state: str = "all",
        severity: Optional[str] = None,
        threat_type: Optional[str] = None,
        search: Optional[str] = None,
    ) -> tuple[List[Dict[str, Any]], int]:
        stmt = select(Event)
        if source_file:
            stmt = stmt.where(Event.source_file == source_file)
        if run_id is not None:
            stmt = stmt.where(Event.run_id == run_id)
        if threat_state and threat_state != "all":
            stmt = stmt.where(Event.analysis_state == threat_state)
        stmt = stmt.order_by(Event.created_at.desc())
        events = self.session.exec(stmt).all()

        detection_ids = [item.detection_id for item in events if item.detection_id]
        detections = {}
        if detection_ids:
            detection_stmt = select(Detection).where(Detection.id.in_(detection_ids))
            detections = {item.id: item for item in self.session.exec(detection_stmt).all()}
        latest_feedback = FeedbackStore(self.session).latest_map([item for item in detection_ids if item is not None])

        search_spec = self._compile_search(search)
        filtered: List[Dict[str, Any]] = []
        for event in events:
            detection = detections.get(event.detection_id)
            feedback = latest_feedback.get(event.detection_id) if event.detection_id else None
            if severity and (not detection or detection.severity != severity):
                continue
            if threat_type:
                lowered_threat = threat_type.strip().lower()
                exact_candidates = {
                    str(item).strip().lower()
                    for item in [
                        event.threat_type or "",
                        detection.threat_type if detection else "",
                    ]
                    if str(item).strip()
                }
                for trace_blob in [
                    event.decision_trace or "",
                    detection.decision_trace if detection and detection.decision_trace else "",
                ]:
                    if not trace_blob:
                        continue
                    try:
                        trace_json = json.loads(trace_blob)
                    except Exception:
                        continue
                    for item in trace_json.get("threat_types", []) or []:
                        if str(item).strip():
                            exact_candidates.add(str(item).strip().lower())
                if lowered_threat not in exact_candidates:
                    continue

            if search_spec["active"]:
                haystack = " ".join(
                    [
                        event.source_file or "",
                        str(event.run_id or ""),
                        str(event.line_number or ""),
                        event.analysis_state or "",
                        event.request or "",
                        event.url or "",
                        event.method or "",
                        str(event.status or ""),
                        event.query or "",
                        event.source_ip or "",
                        event.service_name or "",
                        event.user_agent or "",
                        event.raw_payload or "",
                        event.threat_type or "",
                        detection.threat_type if detection else "",
                        detection.description if detection else "",
                        detection.title if detection else "",
                        detection.template_hash if detection else "",
                        detection.decision_trace if detection and detection.decision_trace else "",
                    ]
                )
                if not self._matches_search(haystack, search_spec):
                    continue

            filtered.append(
                {
                    "event": event,
                    "detection": detection,
                    "feedback": feedback,
                }
            )

        total = len(filtered)
        start = max(page - 1, 0) * page_size
        end = start + page_size
        return filtered[start:end], total

    def _compile_search(self, search: Optional[str]) -> Dict[str, Any]:
        raw = str(search or "").strip()
        if not raw:
            return {"active": False}
        if raw.startswith("re:"):
            pattern = raw[3:].strip()
            if not pattern:
                return {"active": False}
            flags = re.IGNORECASE
            if pattern.startswith("/") and pattern.count("/") >= 2:
                last = pattern.rfind("/")
                body = pattern[1:last]
                flag_text = pattern[last + 1 :]
                flags = 0
                if "i" in flag_text.lower():
                    flags |= re.IGNORECASE
                pattern = body
            try:
                return {"active": True, "mode": "regex", "regex": re.compile(pattern, flags)}
            except re.error:
                return {"active": True, "mode": "plain", "needle": raw.lower()}
        return {"active": True, "mode": "plain", "needle": raw.lower()}

    def _matches_search(self, haystack: str, search_spec: Dict[str, Any]) -> bool:
        if not search_spec.get("active"):
            return True
        if search_spec.get("mode") == "regex":
            regex = search_spec.get("regex")
            try:
                return bool(regex.search(haystack))
            except Exception:
                return False
        return str(search_spec.get("needle") or "") in haystack.lower()

    def list_records_for_template(self, template_hash: str, limit: int = 50) -> List[Dict[str, Any]]:
        events = self.list_by_template_hash(template_hash, limit=limit)
        detection_ids = [item.detection_id for item in events if item.detection_id]
        detections = {}
        if detection_ids:
            detection_stmt = select(Detection).where(Detection.id.in_(detection_ids))
            detections = {item.id: item for item in self.session.exec(detection_stmt).all()}
        latest_feedback = FeedbackStore(self.session).latest_map([item for item in detection_ids if item is not None])
        return [
            {
                "event": event,
                "detection": detections.get(event.detection_id),
                "feedback": latest_feedback.get(event.detection_id) if event.detection_id else None,
            }
            for event in events
        ]

    def list_records_for_event_ids(self, event_ids: List[int]) -> List[Dict[str, Any]]:
        events = self.list_by_ids(event_ids)
        detection_ids = [item.detection_id for item in events if item.detection_id]
        detections = {}
        if detection_ids:
            detection_stmt = select(Detection).where(Detection.id.in_(detection_ids))
            detections = {item.id: item for item in self.session.exec(detection_stmt).all()}
        latest_feedback = FeedbackStore(self.session).latest_map([item for item in detection_ids if item is not None])
        return [
            {
                "event": event,
                "detection": detections.get(event.detection_id),
                "feedback": latest_feedback.get(event.detection_id) if event.detection_id else None,
            }
            for event in events
        ]

    def count_all(self) -> int:
        return int(self.session.exec(select(func.count()).select_from(Event)).one())

    def count_threats(self) -> int:
        stmt = select(func.count()).select_from(Event).where(Event.analysis_state == "threat")
        return int(self.session.exec(stmt).one())

    def count_by_state(self, state: str) -> int:
        stmt = select(func.count()).select_from(Event).where(Event.analysis_state == state)
        return int(self.session.exec(stmt).one())

    def count_recent_threats(self, window_seconds: int) -> int:
        cutoff = datetime.utcnow() - timedelta(seconds=max(window_seconds, 0))
        stmt = (
            select(func.count())
            .select_from(Event)
            .where(Event.analysis_state == "threat")
            .where(Event.created_at >= cutoff)
        )
        return int(self.session.exec(stmt).one())


class PatternStore:
    def __init__(self, session):
        self.session = session

    def get_by_hash(self, template_hash: str) -> Optional[PatternTemplate]:
        stmt = select(PatternTemplate).where(PatternTemplate.template_hash == template_hash)
        return self.session.exec(stmt).first()

    def get_by_hashes(self, template_hashes: List[str]) -> List[PatternTemplate]:
        if not template_hashes:
            return []
        stmt = select(PatternTemplate).where(PatternTemplate.template_hash.in_(template_hashes))
        patterns = self.session.exec(stmt).all()
        order = {value: index for index, value in enumerate(template_hashes)}
        return sorted(patterns, key=lambda item: order.get(item.template_hash, len(order)))

    def upsert_pattern(self, pattern: PatternTemplate) -> PatternTemplate:
        existing = self.get_by_hash(pattern.template_hash)
        if existing:
            existing.updated_at = datetime.utcnow()
            existing.hit_count = (existing.hit_count or 0) + max(1, pattern.hit_count or 1)
            for field in (
                "template_text",
                "service_name",
                "method",
                "endpoint",
                "feature_json",
                "threat_type",
                "confidence",
                "source",
                "embedding_model",
                "metadata_json",
            ):
                value = getattr(pattern, field)
                if value is not None and value != "":
                    if field == "metadata_json":
                        merged = self._merge_metadata(existing.metadata_json, value)
                        setattr(existing, field, json.dumps(merged))
                    else:
                        setattr(existing, field, value)
            self.session.add(existing)
            self.session.commit()
            self.session.refresh(existing)
            return existing

        pattern.updated_at = datetime.utcnow()
        pattern.hit_count = max(1, pattern.hit_count or 1)
        self.session.add(pattern)
        self.session.commit()
        self.session.refresh(pattern)
        return pattern

    def list_patterns(
        self,
        limit: int = 200,
        threat_type: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[PatternTemplate]:
        stmt = select(PatternTemplate)
        if threat_type:
            stmt = stmt.where(PatternTemplate.threat_type == threat_type)
        if search:
            stmt = stmt.where(
                or_(
                    PatternTemplate.template_text.contains(search),
                    PatternTemplate.endpoint.contains(search),
                )
            )
        stmt = stmt.order_by(PatternTemplate.updated_at.desc()).limit(limit)
        return self.session.exec(stmt).all()

    def count_patterns(self) -> int:
        return int(self.session.exec(select(func.count()).select_from(PatternTemplate)).one())

    def adjust_confidence(self, template_hash: str, delta: float) -> Optional[PatternTemplate]:
        pattern = self.get_by_hash(template_hash)
        if not pattern:
            return None
        pattern.confidence = max(0.0, min(1.0, float(pattern.confidence or 0.0) + delta))
        pattern.updated_at = datetime.utcnow()
        self.session.add(pattern)
        self.session.commit()
        self.session.refresh(pattern)
        return pattern

    def set_analyst_override(
        self,
        template_hash: Optional[str],
        label: str,
        threat_type: Optional[str] = None,
        analyst: Optional[str] = None,
        notes: Optional[str] = None,
        severity: Optional[str] = None,
        exact_pattern: Optional[str] = None,
        selected_event_ids: Optional[List[int]] = None,
        task_id: Optional[int] = None,
        feedback_id: Optional[int] = None,
    ) -> Optional[PatternTemplate]:
        if not template_hash:
            return None
        pattern = self.get_by_hash(template_hash)
        if not pattern:
            return None
        metadata = self._load_metadata(pattern.metadata_json)
        metadata["analyst_override"] = {
            "label": label,
            "threat_type": threat_type,
            "severity": severity,
            "analyst": analyst,
            "notes": notes,
            "exact_pattern": exact_pattern,
            "selected_event_ids": selected_event_ids or [],
            "task_id": task_id,
            "feedback_id": feedback_id,
            "updated_at": datetime.utcnow().isoformat(),
        }
        pattern.metadata_json = json.dumps(metadata)
        if label == "fp" and not exact_pattern:
            pattern.source = "analyst-suppressed"
            pattern.confidence = min(float(pattern.confidence or 0.5), 0.25)
        else:
            pattern.source = "analyst-confirmed" if label != "fp" else "analyst-refined"
            if threat_type:
                pattern.threat_type = threat_type
            pattern.confidence = max(float(pattern.confidence or 0.0), 0.92)
        pattern.updated_at = datetime.utcnow()
        self.session.add(pattern)
        self.session.commit()
        self.session.refresh(pattern)
        return pattern

    def get_analyst_override(self, template_hash: Optional[str]) -> Optional[Dict[str, Any]]:
        if not template_hash:
            return None
        pattern = self.get_by_hash(template_hash)
        if not pattern:
            return None
        return self._load_metadata(pattern.metadata_json).get("analyst_override")

    def get_reviewed_examples(self, template_hash: Optional[str]) -> Dict[str, Any]:
        if not template_hash:
            return {"threat_examples": [], "non_threat_examples": []}
        pattern = self.get_by_hash(template_hash)
        if not pattern:
            return {"threat_examples": [], "non_threat_examples": []}
        metadata = self._load_metadata(pattern.metadata_json)
        memory = metadata.get("analyst_memory")
        if not isinstance(memory, dict):
            return {"threat_examples": [], "non_threat_examples": []}
        return {
            "threat_examples": memory.get("threat_examples") or [],
            "non_threat_examples": memory.get("non_threat_examples") or [],
        }

    def regex_entries_for_hashes(self, template_hashes: List[str]) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        for pattern in self.get_by_hashes(template_hashes):
            metadata = self._load_metadata(pattern.metadata_json)
            memory = metadata.get("analyst_memory") if isinstance(metadata.get("analyst_memory"), dict) else {}
            for entry in memory.get("regex_patterns") or []:
                if not isinstance(entry, dict):
                    continue
                item = dict(entry)
                item.setdefault("template_hash", pattern.template_hash)
                item.setdefault("threat_type", pattern.threat_type)
                items.append(item)
        return items

    def append_reviewed_examples(
        self,
        template_hash: Optional[str],
        *,
        threat_type: Optional[str],
        analyst: Optional[str],
        notes: Optional[str],
        exact_pattern: Optional[str],
        threat_examples: Optional[List[Dict[str, Any]]] = None,
        non_threat_examples: Optional[List[Dict[str, Any]]] = None,
        regex_patterns: Optional[List[Dict[str, Any]]] = None,
        attack_kinds: Optional[List[str]] = None,
        threat_types: Optional[List[str]] = None,
    ) -> Optional[PatternTemplate]:
        if not template_hash:
            return None
        pattern = self.get_by_hash(template_hash)
        if not pattern:
            return None
        metadata = self._load_metadata(pattern.metadata_json)
        memory = metadata.get("analyst_memory") if isinstance(metadata.get("analyst_memory"), dict) else {}
        memory["threat_examples"] = self._merge_review_examples(memory.get("threat_examples"), threat_examples)
        memory["non_threat_examples"] = self._merge_review_examples(memory.get("non_threat_examples"), non_threat_examples)
        memory["threat_example_count"] = len(memory["threat_examples"])
        memory["non_threat_example_count"] = len(memory["non_threat_examples"])
        memory["threat_type"] = threat_type or memory.get("threat_type")
        memory["exact_pattern"] = exact_pattern or memory.get("exact_pattern")
        memory["regex_patterns"] = self._merge_review_examples(memory.get("regex_patterns"), regex_patterns, limit=24)
        memory["attack_kinds"] = self._merge_strings(memory.get("attack_kinds"), attack_kinds, limit=12)
        memory["threat_types"] = self._merge_strings(memory.get("threat_types"), threat_types, limit=12)
        memory["analyst"] = analyst or memory.get("analyst")
        memory["notes"] = notes or memory.get("notes")
        memory["updated_at"] = datetime.utcnow().isoformat()
        metadata["analyst_memory"] = memory
        pattern.metadata_json = json.dumps(metadata)
        pattern.updated_at = datetime.utcnow()
        self.session.add(pattern)
        self.session.commit()
        self.session.refresh(pattern)
        return pattern

    def clear_memory_fields(self) -> int:
        patterns = self.session.exec(select(PatternTemplate)).all()
        count = 0
        for pattern in patterns:
            metadata = self._load_metadata(pattern.metadata_json)
            changed = False
            if "analyst_override" in metadata:
                metadata.pop("analyst_override", None)
                changed = True
            if "analyst_memory" in metadata:
                metadata.pop("analyst_memory", None)
                changed = True
            if changed:
                pattern.metadata_json = json.dumps(metadata) if metadata else None
                pattern.updated_at = datetime.utcnow()
                self.session.add(pattern)
                count += 1
        if count:
            self.session.commit()
        return count

    def _load_metadata(self, payload: Optional[str]) -> Dict[str, Any]:
        try:
            data = json.loads(payload or "{}")
        except Exception:
            data = {}
        return data if isinstance(data, dict) else {}

    def _merge_metadata(self, existing_payload: Optional[str], new_payload: Optional[str]) -> Dict[str, Any]:
        merged = self._load_metadata(existing_payload)
        incoming = self._load_metadata(new_payload)
        analyst_override = merged.get("analyst_override")
        analyst_memory = merged.get("analyst_memory")
        merged.update(incoming)
        if analyst_override and "analyst_override" not in incoming:
            merged["analyst_override"] = analyst_override
        if analyst_memory and "analyst_memory" not in incoming:
            merged["analyst_memory"] = analyst_memory
        return merged

    def _merge_review_examples(self, existing: Any, incoming: Optional[List[Dict[str, Any]]], limit: int = 18) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        seen = set()
        for collection in (existing or [], incoming or []):
            iterable = collection if isinstance(collection, list) else [collection]
            for item in iterable:
                if not isinstance(item, dict):
                    continue
                key = item.get("event_id") or item.get("signature_id") or json.dumps(item, sort_keys=True)
                if key in seen:
                    continue
                seen.add(key)
                items.append(item)
        return items[-limit:]

    def _merge_strings(self, existing: Any, incoming: Optional[List[str]], limit: int = 12) -> List[str]:
        values: List[str] = []
        seen = set()
        for collection in (existing or [], incoming or []):
            iterable = collection if isinstance(collection, list) else [collection]
            for item in iterable:
                value = str(item or "").strip()
                if not value or value in seen:
                    continue
                seen.add(value)
                values.append(value)
        return values[-limit:]


class ThreatTaxonomyStore:
    def __init__(self, session):
        self.session = session

    def list_types(self, limit: int = 500, active_only: bool = True) -> List[ThreatTaxonomy]:
        stmt = select(ThreatTaxonomy)
        if active_only:
            stmt = stmt.where(ThreatTaxonomy.status == "active")
        stmt = stmt.order_by(ThreatTaxonomy.canonical_name.asc()).limit(limit)
        return self.session.exec(stmt).all()

    def list_names(self, active_only: bool = True) -> List[str]:
        return [item.canonical_name for item in self.list_types(active_only=active_only)]

    def get_by_name(self, canonical_name: Optional[str]) -> Optional[ThreatTaxonomy]:
        value = str(canonical_name or "").strip()
        if not value:
            return None
        stmt = select(ThreatTaxonomy).where(ThreatTaxonomy.canonical_name == value)
        return self.session.exec(stmt).first()

    def seed_defaults(self, names: List[str]) -> int:
        created = 0
        for name in names:
            if self.get_by_name(name):
                continue
            self.session.add(
                ThreatTaxonomy(
                    canonical_name=name,
                    attack_kind_summary=name,
                    status="active",
                    metadata_json=json.dumps({"seeded": True}),
                )
            )
            created += 1
        if created:
            self.session.commit()
        return created

    def resolve_or_create(
        self,
        candidate: Optional[str],
        *,
        attack_kind_summary: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Optional[ThreatTaxonomy]:
        value = str(candidate or "").strip()
        if not value:
            return None
        existing_names = self.list_names(active_only=False)
        for name in existing_names:
            if name == value or name.lower() == value.lower():
                return self.get_by_name(name)
        record = ThreatTaxonomy(
            canonical_name=value,
            attack_kind_summary=attack_kind_summary or value,
            status="active",
            metadata_json=json.dumps(metadata or {"auto_added": True}),
        )
        self.session.add(record)
        self.session.commit()
        self.session.refresh(record)
        return record


class ThreatRuleStore:
    def __init__(self, session):
        self.session = session

    def list_rules(
        self,
        *,
        limit: int = 500,
        threat_type: Optional[str] = None,
        enabled_only: bool = True,
        search: Optional[str] = None,
    ) -> List[ThreatRule]:
        stmt = select(ThreatRule)
        if enabled_only:
            stmt = stmt.where(ThreatRule.enabled == True)  # noqa: E712
        if threat_type:
            stmt = stmt.where(ThreatRule.threat_type == threat_type)
        if search:
            token = f"%{str(search).strip()}%"
            stmt = stmt.where(
                or_(
                    ThreatRule.threat_type.ilike(token),
                    ThreatRule.regex.ilike(token),
                    ThreatRule.target_field.ilike(token),
                    ThreatRule.attack_kind.ilike(token),
                )
            )
        stmt = stmt.order_by(ThreatRule.threat_type.asc(), ThreatRule.updated_at.desc()).limit(limit)
        return self.session.exec(stmt).all()

    def get(self, rule_id: int) -> Optional[ThreatRule]:
        return self.session.get(ThreatRule, rule_id)

    def get_for_type(self, threat_type: Optional[str], enabled_only: bool = True) -> List[ThreatRule]:
        value = str(threat_type or "").strip()
        if not value:
            return []
        stmt = select(ThreatRule).where(ThreatRule.threat_type == value)
        if enabled_only:
            stmt = stmt.where(ThreatRule.enabled == True)  # noqa: E712
        stmt = stmt.order_by(ThreatRule.updated_at.desc())
        return self.session.exec(stmt).all()

    def upsert_rule(
        self,
        *,
        threat_type: str,
        attack_kind: Optional[str],
        target_field: str,
        regex: str,
        flags: Optional[str] = None,
        field_weights: Optional[Dict[str, float]] = None,
        required_conditions: Optional[List[Dict[str, Any]]] = None,
        suppressor_conditions: Optional[List[Dict[str, Any]]] = None,
        status_code_policy: Optional[Dict[str, Any]] = None,
        validation_stats: Optional[Dict[str, Any]] = None,
        enabled: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
        changed_by: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> ThreatRule:
        target_field = "URL"
        existing = None
        for candidate in self.get_for_type(threat_type, enabled_only=False):
            if str(candidate.target_field or "") == str(target_field or "") and str(candidate.regex or "") == str(regex or ""):
                existing = candidate
                break

        if existing is None:
            existing = ThreatRule(
                threat_type=threat_type,
                attack_kind=attack_kind,
                target_field=target_field,
                regex=regex,
                flags=flags,
                field_weights_json=json.dumps(field_weights or {}),
                required_conditions_json=json.dumps(required_conditions or []),
                suppressor_conditions_json=json.dumps(suppressor_conditions or []),
                status_code_policy_json=json.dumps(status_code_policy or {}),
                validation_stats_json=json.dumps(validation_stats or {}),
                enabled=enabled,
                last_validated_at=datetime.utcnow(),
                metadata_json=json.dumps(metadata or {}),
            )
            self.session.add(existing)
            self.session.commit()
            self.session.refresh(existing)
            ThreatRuleVersionStore(self.session).snapshot_rule(existing, changed_by=changed_by or "seed", reason=reason or "create")
            return existing

        old_regex = existing.regex
        existing.updated_at = datetime.utcnow()
        existing.threat_type = threat_type or existing.threat_type
        existing.attack_kind = attack_kind or existing.attack_kind
        existing.target_field = target_field or existing.target_field
        existing.regex = regex or existing.regex
        existing.flags = flags if flags is not None else existing.flags
        existing.field_weights_json = json.dumps(field_weights or self._parse_json(existing.field_weights_json, {}))
        existing.required_conditions_json = json.dumps(required_conditions or self._parse_json(existing.required_conditions_json, []))
        existing.suppressor_conditions_json = json.dumps(suppressor_conditions or self._parse_json(existing.suppressor_conditions_json, []))
        existing.status_code_policy_json = json.dumps(status_code_policy or self._parse_json(existing.status_code_policy_json, {}))
        existing.validation_stats_json = json.dumps(validation_stats or self._parse_json(existing.validation_stats_json, {}))
        existing.enabled = bool(enabled)
        existing.last_validated_at = datetime.utcnow()
        existing.metadata_json = json.dumps(metadata or self._parse_json(existing.metadata_json, {}))
        self.session.add(existing)
        self.session.commit()
        self.session.refresh(existing)
        if old_regex != existing.regex or reason:
            ThreatRuleVersionStore(self.session).snapshot_rule(existing, changed_by=changed_by or "agent", reason=reason or "update")
        return existing

    def record_validation(
        self,
        rule_id: int,
        *,
        matched_delta: int = 0,
        false_match_delta: int = 0,
        validated_at: Optional[datetime] = None,
    ) -> Optional[ThreatRule]:
        rule = self.get(rule_id)
        if not rule:
            return None
        stats = self._parse_json(rule.validation_stats_json, {})
        stats["match_count"] = int(stats.get("match_count") or 0) + max(int(matched_delta or 0), 0)
        stats["false_match_count"] = int(stats.get("false_match_count") or 0) + max(int(false_match_delta or 0), 0)
        stats["last_delta_at"] = (validated_at or datetime.utcnow()).isoformat()
        rule.validation_stats_json = json.dumps(stats)
        rule.last_validated_at = validated_at or datetime.utcnow()
        rule.updated_at = datetime.utcnow()
        self.session.add(rule)
        self.session.commit()
        self.session.refresh(rule)
        return rule

    def disable_for_type(self, threat_type: str) -> int:
        rules = self.get_for_type(threat_type, enabled_only=False)
        changed = 0
        for rule in rules:
            if not rule.enabled:
                continue
            rule.enabled = False
            rule.updated_at = datetime.utcnow()
            self.session.add(rule)
            changed += 1
        if changed:
            self.session.commit()
        return changed

    def _parse_json(self, value: Optional[str], default: Any) -> Any:
        try:
            parsed = json.loads(value or "null")
        except Exception:
            return default
        return parsed if parsed is not None else default


class ThreatRuleVersionStore:
    def __init__(self, session):
        self.session = session

    def snapshot_rule(self, rule: ThreatRule, *, changed_by: str, reason: Optional[str] = None) -> ThreatRuleVersion:
        stmt = select(func.max(ThreatRuleVersion.version_number)).where(ThreatRuleVersion.rule_id == rule.id)
        current = self.session.exec(stmt).one()
        version = ThreatRuleVersion(
            rule_id=int(rule.id or 0),
            version_number=(int(current or 0) + 1),
            threat_type=rule.threat_type,
            attack_kind=rule.attack_kind,
            target_field=rule.target_field,
            regex=rule.regex,
            flags=rule.flags,
            field_weights_json=rule.field_weights_json,
            required_conditions_json=rule.required_conditions_json,
            suppressor_conditions_json=rule.suppressor_conditions_json,
            status_code_policy_json=rule.status_code_policy_json,
            validation_stats_json=rule.validation_stats_json,
            reason=reason,
            changed_by=changed_by,
        )
        self.session.add(version)
        self.session.commit()
        self.session.refresh(version)
        return version

    def list_versions(self, rule_id: int, limit: int = 20) -> List[ThreatRuleVersion]:
        stmt = (
            select(ThreatRuleVersion)
            .where(ThreatRuleVersion.rule_id == rule_id)
            .order_by(ThreatRuleVersion.version_number.desc(), ThreatRuleVersion.created_at.desc())
            .limit(limit)
        )
        return self.session.exec(stmt).all()


class FieldGateProfileStore:
    def __init__(self, session):
        self.session = session

    def get(self, field_name: str) -> Optional[FieldGateProfile]:
        stmt = select(FieldGateProfile).where(FieldGateProfile.field_name == field_name)
        return self.session.exec(stmt).first()

    def list_profiles(self, limit: int = 200) -> List[FieldGateProfile]:
        stmt = select(FieldGateProfile).order_by(FieldGateProfile.field_name.asc()).limit(limit)
        return self.session.exec(stmt).all()

    def upsert_profile(self, field_name: str, *, description: Optional[str], profile: Dict[str, Any]) -> FieldGateProfile:
        record = self.get(field_name) or FieldGateProfile(field_name=field_name)
        record.description = description or record.description
        record.profile_json = json.dumps(profile or {})
        record.updated_at = datetime.utcnow()
        self.session.add(record)
        self.session.commit()
        self.session.refresh(record)
        return record

    def seed_defaults(self) -> int:
        defaults = {
            "SrcIP": {"operators": ["eq", "ne", "regex", "missing", "present", "cidr_private", "cidr_public"], "notes": "Source IP gates and suppressors."},
            "DstIP": {"operators": ["eq", "ne", "regex", "missing", "present", "cidr_private", "cidr_public"], "notes": "Destination IP gates and suppressors."},
            "URL": {"operators": ["regex", "contains", "eq", "missing", "present"], "notes": "Primary HTTP URL regex matching."},
            "responsecode": {"operators": ["eq", "status_class", "in"], "notes": "Status class policies such as 2xx, 3xx, 4xx, 5xx."},
            "HTTPMethod": {"operators": ["eq", "in"], "notes": "HTTP method gates."},
        }
        created = 0
        for field_name, profile in defaults.items():
            if self.get(field_name):
                continue
            self.upsert_profile(field_name, description=str(profile.get("notes") or ""), profile=profile)
            created += 1
        return created


class AgentChangeLogStore:
    def __init__(self, session):
        self.session = session

    def add(
        self,
        *,
        task_id: Optional[int],
        change_type: str,
        threat_type: Optional[str],
        rule_id: Optional[int],
        old_regex: Optional[str],
        new_regex: Optional[str],
        summary: Optional[Dict[str, Any]],
        status: str = "completed",
    ) -> AgentChangeLog:
        record = AgentChangeLog(
            task_id=task_id,
            change_type=change_type,
            threat_type=threat_type,
            rule_id=rule_id,
            old_regex=old_regex,
            new_regex=new_regex,
            summary_json=json.dumps(summary or {}),
            status=status,
        )
        self.session.add(record)
        self.session.commit()
        self.session.refresh(record)
        return record

    def list_logs(self, limit: int = 200) -> List[AgentChangeLog]:
        stmt = select(AgentChangeLog).order_by(AgentChangeLog.created_at.desc()).limit(limit)
        return self.session.exec(stmt).all()


class FieldWeightStore:
    def __init__(self, session):
        self.session = session

    def _default_weights(self, field_names: List[str]) -> Dict[str, float]:
        names = [str(item).strip() for item in field_names if str(item).strip()]
        if not names:
            return {}
        uniform = round(1.0 / len(names), 8)
        return {name: uniform for name in names}

    def get_or_create(self, field_names: List[str], profile_key: str = "global") -> FieldWeightProfile:
        stmt = select(FieldWeightProfile).where(FieldWeightProfile.profile_key == profile_key)
        profile = self.session.exec(stmt).first()
        if profile:
            return profile
        defaults = self._default_weights(field_names)
        profile = FieldWeightProfile(
            profile_key=profile_key,
            threat_weights_json=json.dumps(defaults),
            safe_weights_json=json.dumps(defaults),
            multipliers_json=json.dumps(
                {
                    "regex_evidence": 1.0,
                    "reviewed_similarity": 1.0,
                    "anomaly_deviation": 1.0,
                }
            ),
            training_counts_json=json.dumps({"updates": 0}),
        )
        self.session.add(profile)
        self.session.commit()
        self.session.refresh(profile)
        return profile

    def load_profile(self, field_names: List[str], profile_key: str = "global") -> Dict[str, Any]:
        profile = self.get_or_create(field_names=field_names, profile_key=profile_key)
        threat_weights = self._parse_json_dict(profile.threat_weights_json, default=self._default_weights(field_names))
        safe_weights = self._parse_json_dict(profile.safe_weights_json, default=self._default_weights(field_names))
        multipliers = self._parse_json_dict(
            profile.multipliers_json,
            default={"regex_evidence": 1.0, "reviewed_similarity": 1.0, "anomaly_deviation": 1.0},
        )
        training_counts = self._parse_json_dict(profile.training_counts_json, default={"updates": 0})
        return {
            "id": profile.id,
            "profile_key": profile.profile_key,
            "threat_weights": threat_weights,
            "safe_weights": safe_weights,
            "multipliers": multipliers,
            "training_counts": training_counts,
        }

    def save_profile(
        self,
        *,
        field_names: List[str],
        threat_weights: Dict[str, float],
        safe_weights: Dict[str, float],
        multipliers: Dict[str, float],
        training_counts: Dict[str, Any],
        profile_key: str = "global",
    ) -> FieldWeightProfile:
        profile = self.get_or_create(field_names=field_names, profile_key=profile_key)
        profile.threat_weights_json = json.dumps(threat_weights)
        profile.safe_weights_json = json.dumps(safe_weights)
        profile.multipliers_json = json.dumps(multipliers)
        profile.training_counts_json = json.dumps(training_counts)
        profile.updated_at = datetime.utcnow()
        self.session.add(profile)
        self.session.commit()
        self.session.refresh(profile)
        return profile

    def _parse_json_dict(self, payload: Optional[str], default: Dict[str, Any]) -> Dict[str, Any]:
        try:
            parsed = json.loads(payload or "{}")
        except Exception:
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        merged = dict(default)
        for key, value in parsed.items():
            merged[key] = value
        return merged


class BaselineProfileStore:
    def __init__(self, session):
        self.session = session

    def get(self, scope_key: str) -> Optional[BaselineProfile]:
        stmt = select(BaselineProfile).where(BaselineProfile.scope_key == scope_key)
        return self.session.exec(stmt).first()

    def load_stats(self, scope_key: str) -> Dict[str, Any]:
        profile = self.get(scope_key)
        if not profile:
            return {"scope_key": scope_key, "sample_count": 0, "stats": {}}
        try:
            stats = json.loads(profile.stats_json or "{}")
        except Exception:
            stats = {}
        return {
            "scope_key": scope_key,
            "sample_count": int(profile.sample_count or 0),
            "stats": stats if isinstance(stats, dict) else {},
            "service_name": profile.service_name,
            "host_name": profile.host_name,
            "daemon": profile.daemon,
        }

    def save_stats(
        self,
        *,
        scope_key: str,
        stats: Dict[str, Any],
        sample_count: int,
        service_name: Optional[str] = None,
        host_name: Optional[str] = None,
        daemon: Optional[str] = None,
    ) -> BaselineProfile:
        profile = self.get(scope_key)
        if not profile:
            profile = BaselineProfile(scope_key=scope_key)
        profile.service_name = service_name or profile.service_name
        profile.host_name = host_name or profile.host_name
        profile.daemon = daemon or profile.daemon
        profile.sample_count = max(int(sample_count or 0), 0)
        profile.stats_json = json.dumps(stats)
        profile.updated_at = datetime.utcnow()
        self.session.add(profile)
        self.session.commit()
        self.session.refresh(profile)
        return profile


class AnalystAgentTaskStore:
    def __init__(self, session):
        self.session = session

    def add(self, task: AnalystAgentTask) -> AnalystAgentTask:
        self.session.add(task)
        self.session.commit()
        self.session.refresh(task)
        return task

    def get(self, task_id: int) -> Optional[AnalystAgentTask]:
        return self.session.get(AnalystAgentTask, task_id)

    def list_tasks(self, limit: int = 100, status: Optional[str] = None) -> List[AnalystAgentTask]:
        stmt = select(AnalystAgentTask)
        if status:
            stmt = stmt.where(AnalystAgentTask.status == status)
        stmt = stmt.order_by(AnalystAgentTask.updated_at.desc()).limit(limit)
        return self.session.exec(stmt).all()

    def find_open_for_template(self, template_hash: str, task_type_prefix: Optional[str] = None) -> Optional[AnalystAgentTask]:
        stmt = select(AnalystAgentTask).where(AnalystAgentTask.template_hash == template_hash).where(AnalystAgentTask.status == "open")
        if task_type_prefix:
            stmt = stmt.where(AnalystAgentTask.task_type.startswith(task_type_prefix))
        stmt = stmt.order_by(AnalystAgentTask.updated_at.desc())
        return self.session.exec(stmt).first()

    def update(self, task: AnalystAgentTask) -> AnalystAgentTask:
        task.updated_at = datetime.utcnow()
        self.session.add(task)
        self.session.commit()
        self.session.refresh(task)
        return task


class AnalystFeedbackRecordStore:
    def __init__(self, session):
        self.session = session

    def add(self, record: AnalystFeedbackRecord) -> AnalystFeedbackRecord:
        self.session.add(record)
        self.session.commit()
        self.session.refresh(record)
        return record

    def get(self, record_id: int) -> Optional[AnalystFeedbackRecord]:
        return self.session.get(AnalystFeedbackRecord, record_id)

    def list_records(
        self,
        limit: int = 200,
        target_type: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[AnalystFeedbackRecord]:
        stmt = select(AnalystFeedbackRecord)
        if target_type:
            stmt = stmt.where(AnalystFeedbackRecord.target_type == target_type)
        if status:
            stmt = stmt.where(AnalystFeedbackRecord.status == status)
        stmt = stmt.order_by(AnalystFeedbackRecord.updated_at.desc()).limit(limit)
        return self.session.exec(stmt).all()

    def list_related(
        self,
        event_ids: Optional[List[int]] = None,
        detection_ids: Optional[List[int]] = None,
        template_hashes: Optional[List[str]] = None,
        limit: int = 1000,
    ) -> List[AnalystFeedbackRecord]:
        clauses = []
        stmt = select(AnalystFeedbackRecord)
        if event_ids:
            clauses.append(AnalystFeedbackRecord.event_id.in_(event_ids))
        if detection_ids:
            clauses.append(AnalystFeedbackRecord.detection_id.in_(detection_ids))
        if template_hashes:
            clauses.append(AnalystFeedbackRecord.template_hash.in_(template_hashes))
        if clauses:
            stmt = stmt.where(or_(*clauses))
        stmt = stmt.order_by(AnalystFeedbackRecord.updated_at.desc(), AnalystFeedbackRecord.id.desc()).limit(limit)
        return self.session.exec(stmt).all()

    def update(self, record: AnalystFeedbackRecord) -> AnalystFeedbackRecord:
        record.updated_at = datetime.utcnow()
        self.session.add(record)
        self.session.commit()
        self.session.refresh(record)
        return record
