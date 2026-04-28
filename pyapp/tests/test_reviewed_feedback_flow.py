import asyncio
import json
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from sqlmodel import SQLModel, Session, create_engine

from pyapp.backend import main
from pyapp.backend.models import ThreatRule
from pyapp.backend.pipeline.embeddings import LogMemoryStore
from pyapp.backend.pipeline.orchestrator import DetectionOrchestrator
from pyapp.backend.pipeline.threat_rule_engine import ThreatRuleEngine
from pyapp.backend.schemas import IngestLogPayload, LogFeedbackPayload
from pyapp.backend.store import EventStore, ThreatRuleStore, ThreatTaxonomyStore


def _raw_http_log(url: str, *, status: int = 500, source_ip: str = "192.168.1.9", user_agent: str = "sqlmap/1.0") -> str:
    return (
        f'<134> Apr 06 12:00:00 web1 nginx: 10.0.0.2 {source_ip} 42 example.com '
        f'[06/Apr/2026:12:00:00 +0000] "GET {url} HTTP/1.1" {status} 1234 20 "-" "{user_agent}"'
    )


class BackendCatalogRefactorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = TemporaryDirectory()
        base = Path(self.tmpdir.name)
        self.db_path = base / "app.db"
        self.engine = create_engine(
            f"sqlite:///{self.db_path.as_posix()}",
            connect_args={"check_same_thread": False},
        )
        SQLModel.metadata.create_all(self.engine)
        self._apply_seed()

        self.original_engine = main.engine
        self.original_orchestrator = main.orchestrator
        self.original_agent = main.analyst_agent

        main.engine = self.engine
        self.orchestrator = DetectionOrchestrator()
        self.orchestrator.log_memory_store = LogMemoryStore(
            index_path=str(base / "reviewed.index"),
            metadata_path=str(base / "reviewed.json"),
        )
        main.orchestrator = self.orchestrator
        main.analyst_agent = self.orchestrator.analyst_agent

    def tearDown(self) -> None:
        main.analyst_agent = self.original_agent
        main.orchestrator = self.original_orchestrator
        main.engine = self.original_engine
        self.engine.dispose()
        self.tmpdir.cleanup()

    def _apply_seed(self) -> None:
        seed_path = Path("pyapp/backend/sql/threat_catalog_seed.sql")
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript(seed_path.read_text(encoding="utf-8"))
            conn.commit()

    def _payload(self, url: str, *, status: int = 500, user_agent: str = "sqlmap/1.0") -> IngestLogPayload:
        return IngestLogPayload(raw=_raw_http_log(url, status=status, user_agent=user_agent))

    def _process(self, session: Session, payload: IngestLogPayload):
        return asyncio.run(self.orchestrator.process_log(payload, session))

    def test_sql_seed_is_idempotent_and_catalog_is_db_owned(self) -> None:
        with Session(self.engine) as session:
            first_taxonomy_count = len(ThreatTaxonomyStore(session).list_names(active_only=False))
            first_rule_count = len(ThreatRuleStore(session).list_rules(limit=500, enabled_only=False))
        self._apply_seed()
        with Session(self.engine) as session:
            second_taxonomy_count = len(ThreatTaxonomyStore(session).list_names(active_only=False))
            second_rule_count = len(ThreatRuleStore(session).list_rules(limit=500, enabled_only=False))
            rules = ThreatRuleStore(session).list_rules(limit=500, enabled_only=False)
        self.assertGreaterEqual(first_taxonomy_count, 22)
        self.assertEqual(first_taxonomy_count, second_taxonomy_count)
        self.assertEqual(first_rule_count, second_rule_count)
        self.assertTrue(rules)
        self.assertTrue(all(rule.target_field == "URL" for rule in rules))

    def test_rule_engine_uses_url_only_for_regex_matching(self) -> None:
        engine = ThreatRuleEngine()
        fields = {
            "HostName": "web1",
            "Daemon": "nginx",
            "DstIP": "10.0.0.2",
            "SrcIP": "192.168.1.9",
            "UserID": "42",
            "domain": "example.com",
            "SystemTStamp": "2026-04-06T12:00:00+00:00",
            "HTTPMethod": "GET",
            "URL": "/healthz",
            "responsecode": "200",
            "RXLen": "1234",
            "TimeTaken": "20",
            "HTTPReferer": "-",
            "UserAgent": "sqlmap/1.7.2",
        }
        rule = ThreatRule(
            threat_type="Recon / Scanner Indicators",
            attack_kind="Recon / Scanner Indicators",
            target_field="UserAgent",
            regex=r"sqlmap",
            flags="IGNORECASE",
            enabled=True,
        )
        evaluation = engine.evaluate(fields, [rule])
        self.assertEqual(evaluation["top_rule_score"], 0.0)
        self.assertEqual(evaluation["top_threat_type"], "")

    def test_deterministic_regex_threat_does_not_call_agent(self) -> None:
        def fail_if_called(**_kwargs):
            raise AssertionError("Low-confidence agent should not run for a confident regex hit")

        self.orchestrator.analyst_agent.classify_low_confidence = fail_if_called
        with Session(self.engine) as session:
            result = self._process(session, self._payload("/download?file=../../../../etc/passwd", status=404, user_agent="curl/7.81.0"))
        self.assertEqual(result["event"].analysis_state, "threat")
        self.assertIsNotNone(result["finding"])
        self.assertEqual(result["finding"].source_engine, "regex-rule-engine")
        self.assertEqual(self.orchestrator.metrics.llm_calls, 0)

    def test_autonomous_fn_feedback_updates_root_only(self) -> None:
        with Session(self.engine) as session:
            root_result = self._process(session, self._payload("/custom-probe?id=1", status=200, user_agent="Mozilla/5.0"))
            other_result = self._process(session, self._payload("/custom-probe?id=2", status=200, user_agent="Mozilla/5.0"))
            root_event = root_result["event"]
            other_event = other_result["event"]

            def fake_repair_from_feedback(**_kwargs):
                return {
                    "feedback_label": "fn",
                    "threat_type": "SQL Injection",
                    "threat_types": ["SQL Injection"],
                    "attack_kind": "SQL Injection",
                    "severity": "High",
                    "pattern_regex": r"(?i)/custom-probe\\?id=1",
                    "memory_target_field": "URL",
                    "validation_stats": {
                        "validated": True,
                        "target_field": "URL",
                        "regex": r"(?i)/custom-probe\\?id=1",
                        "threat_matches": 0,
                        "safe_matches": 0,
                        "reviewed_match_count": 0,
                        "safe_overlap_count": 0,
                        "precision": 1.0,
                        "root_match": True,
                        "novel_bootstrap": True,
                        "ambiguous_event_ids": [],
                    },
                    "iterations": [],
                    "explanation": "Agent derived a URL-only regex that isolates the corrected FN log.",
                }

            main.analyst_agent.repair_from_feedback = fake_repair_from_feedback
            response = main.submit_log_feedback(LogFeedbackPayload(event_id=int(root_event.id), label="fn", notes="missed threat"), session)

            updated_root = EventStore(session).get(int(root_event.id))
            unchanged_other = EventStore(session).get(int(other_event.id))
            rules = ThreatRuleStore(session).get_for_type("SQL Injection", enabled_only=False)

        self.assertEqual(response.label, "fn")
        self.assertEqual(updated_root.analysis_state, "threat")
        self.assertEqual(unchanged_other.analysis_state, "non-threat")
        self.assertTrue(any(rule.regex == r"(?i)/custom-probe\\?id=1" and rule.target_field == "URL" for rule in rules))


if __name__ == "__main__":
    unittest.main()
