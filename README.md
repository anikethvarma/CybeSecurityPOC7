# Threat Detection Pipeline Application

End-to-end threat detection app for Apache-style logs. It supports:

- Structured CSV files with headers
- CSV files where a field like `logevent` contains raw syslog/httpd lines
- Raw syslog/Apache combined lines (auto-decoded)

The app includes:

- File-triggered ingestion (`data/input` watcher)
- Raw log decoding to structured fields (`method`, `url`, `status`, `user_agent`, `ip`, timestamp)
- PII anonymization (hashed IPs)
- OWASP signature detection (regex rules)
- Anomaly scoring (streaming behavioral signals)
- Optional LLM classification through Ollama-compatible API
- SQLite persistence for runs, events, and detections
- Built-in HTTP API + live dashboard
- Automatic JSON export after each completed run

## Requirements

- Node.js 22+ (tested on Node 24)

No external npm packages are required.

## Quick Start

```bash
npm start
```

This starts:

- file watcher on `data/input`
- API + dashboard on `http://localhost:8080`
- SQLite database at `data/threat_detection.db`

Watcher file types:

- `.csv`
- `.log`
- `.txt`

## Commands

```bash
npm run watch                # watcher only
npm run serve                # API/dashboard only
npm run train                # train few-shot LLM model from current DB detections
npm run train -- <file>      # train from labeled CSV/JSON/JSONL file
npm run train-anomaly -- <file>   # train anomaly model from normal traffic file
npm run train-anomaly             # train anomaly model from DB events (suspicious=0 by default)
npm run predict-anomaly -- <file> # score file with trained anomaly model
npm run process              # process sample/apache_sample.csv once
node src/index.js process <path-to-log-or-csv>
node src/index.js train [path-to-labeled-file]
node src/index.js train-anomaly [path-to-normal-log-or-csv]
node src/index.js predict-anomaly <path-to-log-or-csv>
node src/index.js init       # initialize DB schema only
npm test                     # run tests
```

## Environment Variables

- `INPUT_DIR` (default: `data/input`)
- `DB_PATH` (default: `data/threat_detection.db`)
- `OUTPUT_DIR` (default: `data/output`)
- `JSON_EXPORT_ENABLED` (`true`/`false`, default: `true`)
- `API_PORT` (default: `8080`)
- `SCAN_INTERVAL_MS` (default: `15000`)
- `BATCH_SIZE` (default: `10000`)
- `ANOMALY_THRESHOLD` (default: `0.65`)
- `ANOMALY_MODEL_PATH` (default: `data/models/anomaly_model.json`)
- `ANOMALY_TRAIN_QUANTILE` (default: `0.97`)
- `ANOMALY_TRAIN_SOURCE_LIMIT` (default: `50000`)
- `ANOMALY_TRAIN_DB_SUSPICIOUS` (default: `0`)
- `ANOMALY_PREDICT_MAX_ITEMS` (default: `200`)
- `PII_SALT` (default: `change-me-in-production`)
- `PROCESS_EXISTING_ON_START` (`true`/`false`, default: `true`)
- `LLM_ENDPOINT` (optional, example: `http://localhost:11434`)
- `LLM_MODEL` (default: `llama3.1:latest`)
- `LLM_TIMEOUT_MS` (default: `15000`)
- `LLM_TRAINED_MODEL_PATH` (default: `data/models/llm_fewshot_model.json`)
- `LLM_FEWSHOT_TOP_K` (default: `3`)
- `LLM_TRAIN_SOURCE_LIMIT` (default: `5000`)
- `LLM_TRAIN_MAX_PER_THREAT` (default: `20`)

## Threat Coverage

Signature detection now includes these categories:

- Cross-Site Scripting (XSS)
- Sensitive Information Disclosure
- Broken Authentication
- Server-Side Template Injection (SSTI)
- Path Traversal
- OS Command Injection
- CSRF
- Rate Limiting Bypass
- IDOR
- Clickjacking
- Insecure Input Validation
- Open Redirect
- Cache Deception
- Cache Poisoning
- Local File Inclusion (LFI)
- Server Side Request Forgery (SSRF)
- Hardcoded Credential Exposure
- Remote Code Execution (RCE)
- Authentication Failures
- Recon / Scanner Indicators
- SQL Injection
- Blind SQL Injection

## JSON Export Schema

After each completed run, a JSON file is written to `OUTPUT_DIR` using this exact column set:

- `threat_id`
- `title`
- `threat_type`
- `severity`
- `confidence`
- `description`
- `evidence`
- `matched_patterns`
- `mitigation`
- `source_ip`
- `target_ip`
- `hostname`
- `username`
- `event_type`
- `attack_vector`
- `impact_assessment`
- `chunk`
- `created_at`

Example file name:

- `run-5-orglog1-detections.json`

## LLM Training Workflow

This app now supports a trainable LLM-assisted classifier using a few-shot model file.

1. Train from current detections in SQLite:

```bash
npm run train
```

2. Or train from your own labeled dataset file:

```bash
npm run train -- C:\path\to\labeled.csv
```

Supported file types: `.csv`, `.json`, `.jsonl`

Required labeled field: `threat_type` (or `label`)

Useful input fields: `request`, `logevent`, `raw_log`, `url`, `query`, `method`, `status`, `user_agent`, `severity`, `mitre_technique`, `summary`.

Training output:

- Default model path: `data/models/llm_fewshot_model.json`
- The LLM client automatically loads this file and injects top similar examples into prompts for better classification consistency.

## Anomaly Model Workflow

This app also supports a trained anomaly model using normalized log features.

1. Train from known normal traffic file:

```bash
npm run train-anomaly -- C:\path\to\normal_traffic.csv
```

2. Or train from DB events:

```bash
npm run train-anomaly
```

3. Score a new file:

```bash
npm run predict-anomaly -- C:\path\to\incoming_logs.csv
```

Outputs:

- Model file: `data/models/anomaly_model.json`
- Prediction report: `data/output/anomaly-predictions-<input-name>.json`

Pipeline behavior:

- If `ANOMALY_MODEL_PATH` exists, runtime anomaly scoring uses the trained model threshold.
- If model file is missing, it falls back to heuristic anomaly scoring.

## API Endpoints

- `GET /health`
- `GET /api/stats`
- `GET /api/runs?limit=20`
- `GET /api/detections?limit=100&severity=High`
- `GET /` (dashboard)

## Notes

- LLM classification is best-effort and optional. If `LLM_ENDPOINT` is not set, the app still runs fully with rule + anomaly detection.
- Sample input logs are provided at `sample/apache_sample.csv` and `sample/raw_sample.log`.
