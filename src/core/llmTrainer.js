const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');
const { readCsvRecords } = require('../utils/csv');
const { RULES } = require('./owaspRules');

const SEVERITIES = ['Low', 'Medium', 'High', 'Critical'];
const KNOWN_THREATS = Array.from(new Set(RULES.map((rule) => rule.threatType)));

const THREAT_ALIASES = {
  xss: 'Cross-Site Scripting (XSS)',
  sqli: 'SQL Injection',
  'blind sqli': 'Blind SQL Injection',
  ssrf: 'Server Side Request Forgery (SSRF)',
  lfi: 'Local File Inclusion (LFI)',
  rce: 'Remote Code Execution (RCE)',
  ssti: 'Server-Side Template Injection (SSTI)',
};

function severityScore(value) {
  const index = SEVERITIES.findIndex((entry) => entry.toLowerCase() === String(value || '').toLowerCase());
  return index >= 0 ? index : -1;
}

function higherSeverity(a, b) {
  const scoreA = severityScore(a);
  const scoreB = severityScore(b);
  if (scoreA < 0) {
    return scoreB < 0 ? 'Medium' : b;
  }
  if (scoreB < 0) {
    return a;
  }
  return scoreA >= scoreB ? a : b;
}

function buildDefaultSeverityByThreat() {
  const map = new Map();
  for (const rule of RULES) {
    const current = map.get(rule.threatType);
    map.set(rule.threatType, higherSeverity(current, rule.severity));
  }
  return map;
}

const DEFAULT_SEVERITY_BY_THREAT = buildDefaultSeverityByThreat();
const DEFAULT_MITRE_BY_THREAT = new Map(RULES.map((rule) => [rule.threatType, rule.mitreTechnique]));

function cleanText(value) {
  return String(value || '')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeThreatType(value) {
  const cleaned = cleanText(value).replace(/\s+attempt$/i, '');
  if (!cleaned) {
    return '';
  }

  const lowered = cleaned.toLowerCase();
  if (THREAT_ALIASES[lowered]) {
    return THREAT_ALIASES[lowered];
  }

  const exact = KNOWN_THREATS.find((entry) => entry.toLowerCase() === lowered);
  if (exact) {
    return exact;
  }

  const contains = KNOWN_THREATS.find(
    (entry) => entry.toLowerCase().includes(lowered) || lowered.includes(entry.toLowerCase()),
  );
  return contains || cleaned;
}

function normalizeSeverity(value, fallback = 'Medium') {
  const cleaned = cleanText(value);
  if (!cleaned) {
    return fallback;
  }

  const match = SEVERITIES.find((entry) => entry.toLowerCase() === cleaned.toLowerCase());
  return match || fallback;
}

function toConfidence(value) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) {
    return 0.85;
  }

  if (parsed > 1) {
    return Math.max(0, Math.min(1, parsed / 100));
  }

  return Math.max(0, Math.min(1, parsed));
}

function getField(record, keys) {
  const source = record && typeof record === 'object' ? record : {};
  const entries = Object.entries(source);

  for (const key of keys) {
    if (source[key] !== undefined && source[key] !== null && cleanText(source[key])) {
      return cleanText(source[key]);
    }

    const lowered = key.toLowerCase();
    const found = entries.find(([entryKey, entryValue]) => {
      return entryKey.toLowerCase() === lowered && entryValue !== undefined && entryValue !== null && cleanText(entryValue);
    });

    if (found) {
      return cleanText(found[1]);
    }
  }

  return '';
}

function buildInputText(record) {
  const method = getField(record, ['method', 'http_method']);
  const url = getField(record, ['url', 'path', 'endpoint', 'request_uri']);
  const query = getField(record, ['query']);
  const status = getField(record, ['status', 'status_code', 'http_status']);
  const request = getField(record, ['request', 'raw_line', 'logevent', 'raw_log', 'raw', 'message', 'event', 'payload']);
  const userAgent = getField(record, ['user_agent', 'ua', 'http_user_agent']);
  const evidence = getField(record, ['evidence', 'evidence_json', 'matched_patterns']);
  const summary = getField(record, ['summary', 'description']);

  const requestLine =
    request || [method, url + (query ? `?${query}` : ''), status ? `HTTP status=${status}` : ''].filter(Boolean).join(' ');

  const parts = [
    requestLine,
    method ? `method=${method}` : '',
    url ? `url=${url}` : '',
    query ? `query=${query}` : '',
    status ? `status=${status}` : '',
    userAgent ? `user_agent=${userAgent}` : '',
    evidence ? `evidence=${evidence}` : '',
    summary ? `summary=${summary}` : '',
  ].filter(Boolean);

  return cleanText(parts.join(' | ')).slice(0, 2_000);
}

function buildEventShape(record) {
  const method = getField(record, ['method', 'http_method']);
  const url = getField(record, ['url', 'path', 'endpoint', 'request_uri']);
  const query = getField(record, ['query']);
  const status = getField(record, ['status', 'status_code', 'http_status']);
  const userAgent = getField(record, ['user_agent', 'ua', 'http_user_agent']);
  const request = getField(record, ['request', 'raw_line', 'logevent', 'raw_log', 'raw', 'message', 'event', 'payload']);

  return {
    method: method || '',
    url: url || '',
    query: query || '',
    status: status || '',
    user_agent: userAgent || '',
    request: request || '',
  };
}

function normalizeTrainingExample(record, sourceLabel) {
  const threatType = normalizeThreatType(getField(record, ['threat_type', 'label', 'threat', 'title']));
  if (!threatType) {
    return null;
  }

  const fallbackSeverity = DEFAULT_SEVERITY_BY_THREAT.get(threatType) || 'Medium';
  const severity = normalizeSeverity(getField(record, ['severity']), fallbackSeverity);
  const inputText = buildInputText(record);

  if (!inputText) {
    return null;
  }

  return {
    threat_type: threatType,
    severity,
    mitre_technique:
      getField(record, ['mitre_technique', 'mitreTechnique']) || DEFAULT_MITRE_BY_THREAT.get(threatType) || '',
    confidence: toConfidence(getField(record, ['confidence'])),
    summary: getField(record, ['summary', 'description']) || `${threatType} identified from prior labeled data.`,
    input_text: inputText,
    event: buildEventShape(record),
    source: sourceLabel,
  };
}

function dedupeExamples(examples) {
  const seen = new Set();
  const out = [];

  for (const example of examples) {
    const signature = `${example.threat_type}::${example.input_text.toLowerCase()}`;
    if (seen.has(signature)) {
      continue;
    }
    seen.add(signature);
    out.push(example);
  }

  return out;
}

function capExamplesPerThreat(examples, maxPerThreat) {
  const sorted = [...examples].sort((a, b) => {
    if (a.threat_type !== b.threat_type) {
      return a.threat_type.localeCompare(b.threat_type);
    }
    if (b.confidence !== a.confidence) {
      return b.confidence - a.confidence;
    }
    return b.input_text.length - a.input_text.length;
  });

  const byThreatCount = new Map();
  const out = [];

  for (const example of sorted) {
    const current = byThreatCount.get(example.threat_type) || 0;
    if (current >= maxPerThreat) {
      continue;
    }
    byThreatCount.set(example.threat_type, current + 1);
    out.push(example);
  }

  return out;
}

function summarizeThreats(examples) {
  const counts = new Map();
  for (const example of examples) {
    counts.set(example.threat_type, (counts.get(example.threat_type) || 0) + 1);
  }

  return Array.from(counts.entries())
    .map(([threat_type, count]) => ({ threat_type, count }))
    .sort((a, b) => b.count - a.count || a.threat_type.localeCompare(b.threat_type));
}

async function loadRowsFromJsonl(filePath) {
  const rows = [];
  const stream = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  try {
    for await (const line of rl) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }

      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object') {
          rows.push(parsed);
        }
      } catch {
        // ignore malformed rows
      }
    }
  } finally {
    rl.close();
    stream.close();
  }
  return rows;
}

async function loadRowsFromFile(filePath) {
  const resolved = path.resolve(filePath);
  const ext = path.extname(resolved).toLowerCase();

  if (ext === '.json') {
    const payload = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    return Array.isArray(payload) ? payload : [];
  }

  if (ext === '.jsonl') {
    return loadRowsFromJsonl(resolved);
  }

  const rows = [];
  for await (const row of readCsvRecords(resolved)) {
    rows.push(row);
  }
  return rows;
}

function writeModelFile(filePath, payload) {
  const target = path.resolve(filePath);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(payload, null, 2), 'utf8');
  return target;
}

function toTrainingRowsFromDb(dbRows) {
  return dbRows.map((row) => {
    return {
      threat_type: row.threat_type,
      severity: row.severity,
      mitre_technique: row.mitre_technique,
      confidence: row.confidence,
      summary: row.summary,
      method: row.method,
      url: row.url,
      query: row.query,
      status: row.status,
      user_agent: row.user_agent,
      request: `${row.method || ''} ${row.url || ''}${row.query ? `?${row.query}` : ''}`.trim(),
      evidence_json: row.evidence_json,
      source_file: row.source_file,
    };
  });
}

class LlmFewShotTrainer {
  constructor({ db, modelPath, maxExamplesPerThreat = 20 }) {
    this.db = db || null;
    this.modelPath = modelPath;
    this.maxExamplesPerThreat = maxExamplesPerThreat;
  }

  buildModelFromRows(rows, sourceLabel) {
    const normalized = rows
      .map((row) => normalizeTrainingExample(row, sourceLabel))
      .filter(Boolean);
    const deduped = dedupeExamples(normalized);
    return capExamplesPerThreat(deduped, Math.max(1, this.maxExamplesPerThreat));
  }

  persistModel(examples, sourceLabel, outputPath) {
    if (!examples.length) {
      throw new Error('No labeled examples were found. Provide rows with threat_type and log/request fields.');
    }

    const payload = {
      schema_version: 1,
      model_type: 'llm_fewshot',
      created_at: new Date().toISOString(),
      source: sourceLabel,
      total_examples: examples.length,
      threat_distribution: summarizeThreats(examples),
      examples,
    };

    const filePath = writeModelFile(outputPath || this.modelPath, payload);
    return {
      filePath,
      totalExamples: payload.total_examples,
      threatDistribution: payload.threat_distribution,
    };
  }

  async trainFromFile(filePath, options = {}) {
    const rows = await loadRowsFromFile(filePath);
    const examples = this.buildModelFromRows(rows, path.resolve(filePath));
    return this.persistModel(examples, path.resolve(filePath), options.outputPath || this.modelPath);
  }

  async trainFromDatabase(options = {}) {
    if (!this.db || typeof this.db.getDetections !== 'function') {
      throw new Error('Database instance with getDetections() is required for training from DB.');
    }

    const limit = Number.isFinite(options.limit) ? options.limit : 5_000;
    const rows = this.db.getDetections({ limit: Math.max(1, limit) });
    const normalizedRows = toTrainingRowsFromDb(rows);
    const examples = this.buildModelFromRows(normalizedRows, 'database');
    return this.persistModel(examples, 'database', options.outputPath || this.modelPath);
  }
}

module.exports = {
  LlmFewShotTrainer,
  normalizeSeverity,
  normalizeThreatType,
};
