from typing import List

from sqlmodel import Session, select

from .db import engine
from .models import ThreatTaxonomy

BENIGN_LABEL = "Benign"


def list_threat_names() -> List[str]:
    with Session(engine) as session:
        stmt = select(ThreatTaxonomy).where(ThreatTaxonomy.status == "active").order_by(ThreatTaxonomy.canonical_name.asc())
        return [row.canonical_name for row in session.exec(stmt).all() if str(row.canonical_name or "").strip()]
