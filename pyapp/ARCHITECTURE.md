# Cybersecurity Log Intelligence Platform

## Textual Architecture Diagram

```text
[Kafka / API Producers]
        |
        v
[FastAPI Ingestion Gateway]
        |
        v
[Normalization] -> [Template Extraction + Cache] -> [Security Feature Extraction]
        |                      |                               |
        |                      |                               +--> compact feature JSON
        |                      v
        |              [Pattern Cache / Template DB]
        |
        +--> [Rule Engine Fast Path] ---------------------+
        |                                                 |
        +--> [Embedding Service via Ollama] -> [FAISS] ---+--> [Decision Orchestrator]
        |                                                 |          |
        +--> [LLM Reasoning via Ollama, gated <1%] -------+          |
        |                                                            v
        +--> [Short-Term Memory] + [Episodic Feedback] ----> [SQLite Incident Store]
                                                                     |
                                                                     +--> [WebSocket Live Threat Feed]
                                                                     +--> [React Dashboard]
```

## Backend Folder Structure

```text
pyapp/backend/
  main.py
  settings.py
  db.py
  models.py
  store.py
  schemas.py
  pipeline/
    contracts.py
    normalization.py
    templating.py
    features.py
    rule_engine.py
    embeddings.py
    reasoning.py
    memory_system.py
    streaming.py
    recommendations.py
    orchestrator.py
```

## Frontend Structure

```text
pyapp/frontend-app/
  package.json
  vite.config.js
  src/
    App.jsx
    main.jsx
    styles.css
    components/
      MetricStrip.jsx
      SearchFilters.jsx
      LiveThreatFeed.jsx
      ThreatDetailsPanel.jsx
      IncidentTimeline.jsx
      PatternExplorer.jsx
```

## Key APIs

- `POST /api/v1/ingest/logs`
- `GET /api/v1/threats`
- `GET /api/v1/patterns`
- `GET /api/v1/timeline`
- `GET /api/v1/metrics`
- `POST /api/v1/feedback`
- `GET /runtime/settings`
- `PUT /runtime/settings`
- `WS /ws/threats`

## Sample Detection Flow

Input log:

```text
<150>Jan 28 09:00:01 servernameabc httpd[12345]: 10.0.0.9 0.1.0.1 12345 abc.example.net - - [28/Jan/2026:09:00:01 +0530] "GET /download?file=../../etc/passwd HTTP/1.1" 404 - 1 "-" "curl/8.2"
```

Processing summary:

1. Normalizer extracts `source_ip=10.0.0.9`, `endpoint=/download`, `method=GET`, `query_string=file=../../etc/passwd`, `status_code=404`.
2. Template extractor builds `GET /download?file=../../etc/passwd status:404`.
3. Feature extractor flags traversal, LFI, scanner user-agent, and suspicious symbols.
4. Rule engine matches `PATH_TRAVERSAL` before LLM escalation.
5. Detection is stored, pattern confidence is updated, and the finding is streamed to the dashboard.

Example output:

```json
{
  "threat_type": "Path Traversal",
  "confidence": 0.96,
  "evidence": [
    "../",
    "GET /download?file=../../etc/passwd status:404"
  ],
  "source_ip": "10.0.0.9",
  "endpoint": "/download",
  "timestamp": "2026-01-28T09:00:01+05:30",
  "explanation": "Directory traversal syntax indicates an attempt to access files outside the intended root.",
  "recommended_action": "Deny the request, validate canonicalized paths, and review file-serving endpoints for traversal controls."
}
```

## Scaling Strategy

- Use Kafka partitions keyed by `service_name + source_ip` so ordering is preserved for short-term memory while throughput scales horizontally.
- Run multiple FastAPI workers behind an internal load balancer, but keep template/vector memory on shared storage or promote FAISS to Milvus for distributed search.
- Batch new-template embedding work off the hot path when pattern novelty spikes; the current code already limits embedding to new or weakly classified templates.
- Keep LLM usage gated by `llm_trigger_score` and `llm_max_ratio`; most events should terminate in rules or vector memory.
- Move SQLite to PostgreSQL for multi-writer production deployments while keeping the same SQLModel store layer.
