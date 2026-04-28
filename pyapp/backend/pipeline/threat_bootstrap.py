from typing import Dict, Union

from ..db import apply_sql_seed
from ..store import ThreatRuleStore, ThreatTaxonomyStore


async def bootstrap_threat_catalog(orchestrator, session, write_csv: bool = True) -> Dict[str, Union[int, str]]:
    del write_csv
    apply_sql_seed()
    orchestrator.reload_vector_store()
    return {
        "seeded_threat_types": len(ThreatTaxonomyStore(session).list_names(active_only=False)),
        "created_rules": len(ThreatRuleStore(session).list_rules(limit=2000, enabled_only=False)),
        "updated_rules": 0,
        "created_reviewed_logs": 0,
        "sample_csv_path": "",
    }
