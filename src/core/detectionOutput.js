const THREAT_METADATA = {
  'Cross-Site Scripting (XSS)': {
    title: 'Cross-Site Scripting (XSS) Attempt',
    threatType: 'XSS',
    description: 'Detected XSS patterns in request input.',
    mitigation: 'Escape special characters, validate input, and enforce Content Security Policy (CSP).',
    attackVector: 'Injection via URL/body parameter',
    impactAssessment: 'Potential script execution in victim browser and session compromise.',
  },
  'Cross-Site Scripting': {
    title: 'Cross-Site Scripting (XSS) Attempt',
    threatType: 'XSS',
    description: 'Detected XSS patterns in request input.',
    mitigation: 'Escape special characters, validate input, and enforce Content Security Policy (CSP).',
    attackVector: 'Injection via URL/body parameter',
    impactAssessment: 'Potential script execution in victim browser and session compromise.',
  },
  'Sensitive Information Disclosure': {
    title: 'Sensitive Information Disclosure Detected',
    threatType: 'Info Disclosure',
    description: 'Detected patterns suggesting exposure of credentials or sensitive data.',
    mitigation: 'Mask sensitive fields, rotate exposed secrets, and remove confidential data from logs/responses.',
    attackVector: 'Data exposure through request/response path or parameters',
    impactAssessment: 'Potential credential leakage and unauthorized data access.',
  },
  'Broken Authentication': {
    title: 'Broken Authentication Indicator',
    threatType: 'Broken Auth',
    description: 'Detected authentication logic bypass indicators or unsafe auth tokens.',
    mitigation: 'Enforce secure auth flows, token validation, MFA, and strict session controls.',
    attackVector: 'Authentication bypass via crafted auth parameters',
    impactAssessment: 'Potential unauthorized account access.',
  },
  'Authentication Failures': {
    title: 'Authentication Failure Pattern',
    threatType: 'Auth Failures',
    description: 'Detected repeated/explicit authentication failure indicators.',
    mitigation: 'Apply account lockouts, rate limiting, and suspicious-login monitoring.',
    attackVector: 'Credential abuse against login/auth endpoints',
    impactAssessment: 'Potential brute-force or credential stuffing activity.',
  },
  'Server-Side Template Injection (SSTI)': {
    title: 'SSTI Attempt Detected',
    threatType: 'SSTI',
    description: 'Detected server-side template injection payload patterns.',
    mitigation: 'Avoid rendering untrusted template input and sandbox template engines.',
    attackVector: 'Template expression injection',
    impactAssessment: 'Potential server-side code execution and data exposure.',
  },
  'Path Traversal': {
    title: 'Path Traversal Attempt',
    threatType: 'Path Traversal',
    description: 'Detected directory traversal payload targeting local file paths.',
    mitigation: 'Normalize paths, enforce allowlists, and reject traversal sequences.',
    attackVector: 'Traversal via URL path or parameter',
    impactAssessment: 'Potential unauthorized file disclosure.',
  },
  'Local File Inclusion (LFI)': {
    title: 'Local File Inclusion Attempt',
    threatType: 'LFI',
    description: 'Detected local file inclusion payload indicators.',
    mitigation: 'Disallow user-controlled include paths and use strict file allowlists.',
    attackVector: 'File inclusion via request parameters',
    impactAssessment: 'Potential source code disclosure or execution.',
  },
  'Local/Remote File Inclusion': {
    title: 'Local File Inclusion Attempt',
    threatType: 'LFI',
    description: 'Detected local/remote file inclusion payload indicators.',
    mitigation: 'Disallow user-controlled include paths and use strict file allowlists.',
    attackVector: 'File inclusion via request parameters',
    impactAssessment: 'Potential source code disclosure or execution.',
  },
  'OS Command Injection': {
    title: 'OS Command Injection Attempt',
    threatType: 'Command Injection',
    description: 'Detected shell command injection syntax in request content.',
    mitigation: 'Avoid shell execution with untrusted input and enforce strict input validation.',
    attackVector: 'Command injection via URL/body parameters',
    impactAssessment: 'Potential host compromise and arbitrary command execution.',
  },
  'Command Injection': {
    title: 'OS Command Injection Attempt',
    threatType: 'Command Injection',
    description: 'Detected shell command injection syntax in request content.',
    mitigation: 'Avoid shell execution with untrusted input and enforce strict input validation.',
    attackVector: 'Command injection via URL/body parameters',
    impactAssessment: 'Potential host compromise and arbitrary command execution.',
  },
  CSRF: {
    title: 'CSRF Indicator Detected',
    threatType: 'CSRF',
    description: 'Detected potential CSRF bypass/token abuse patterns.',
    mitigation: 'Use robust anti-CSRF tokens, origin checks, and SameSite cookie protections.',
    attackVector: 'Cross-site request forgery via token/origin manipulation',
    impactAssessment: 'Potential unauthorized state-changing actions.',
  },
  'Rate Limiting Bypass': {
    title: 'Rate Limiting Bypass Indicator',
    threatType: 'Rate Limit Bypass',
    description: 'Detected headers/parameters commonly used to evade rate limiting.',
    mitigation: 'Apply server-side identity-aware throttling and trusted proxy validation.',
    attackVector: 'Header/identity spoofing to avoid throttling',
    impactAssessment: 'Potential request flooding and brute-force acceleration.',
  },
  IDOR: {
    title: 'IDOR Indicator Detected',
    threatType: 'IDOR',
    description: 'Detected insecure direct object reference patterns in identifiers.',
    mitigation: 'Enforce object-level authorization checks for every resource access.',
    attackVector: 'Object identifier tampering',
    impactAssessment: 'Potential unauthorized access to other users\' data.',
  },
  Clickjacking: {
    title: 'Clickjacking Indicator Detected',
    threatType: 'Clickjacking',
    description: 'Detected clickjacking-related header/frame manipulation indicators.',
    mitigation: 'Set X-Frame-Options / frame-ancestors and protect sensitive UI flows.',
    attackVector: 'UI redress / iframe abuse',
    impactAssessment: 'Potential deceptive user actions and unauthorized transactions.',
  },
  'Insecure Input Validation': {
    title: 'Insecure Input Validation Indicator',
    threatType: 'Input Validation',
    description: 'Detected malformed/suspicious input likely targeting weak validators.',
    mitigation: 'Use strict allowlist validation, canonicalization, and context-aware encoding.',
    attackVector: 'Malformed payload injection',
    impactAssessment: 'Potential downstream injection and logic abuse.',
  },
  'Open Redirect': {
    title: 'Open Redirect Attempt',
    threatType: 'Open Redirect',
    description: 'Detected open redirect parameters pointing to external destinations.',
    mitigation: 'Allowlist redirect targets and sign/validate redirect URLs.',
    attackVector: 'Redirect parameter tampering',
    impactAssessment: 'Potential phishing and token theft via redirect chains.',
  },
  'Cache Deception': {
    title: 'Cache Deception Indicator',
    threatType: 'Cache Deception',
    description: 'Detected cache deception URL patterns on sensitive routes.',
    mitigation: 'Disable caching on authenticated/sensitive paths and normalize cache keys.',
    attackVector: 'Cache key/path manipulation',
    impactAssessment: 'Potential leakage of sensitive cached responses.',
  },
  'Cache Poisoning': {
    title: 'Cache Poisoning Indicator',
    threatType: 'Cache Poisoning',
    description: 'Detected cache poisoning header/query manipulation patterns.',
    mitigation: 'Normalize untrusted headers and separate cache keys from user-controlled input.',
    attackVector: 'Cache metadata/header poisoning',
    impactAssessment: 'Potential malicious content served from cache to other users.',
  },
  'Server Side Request Forgery (SSRF)': {
    title: 'Server Side Request Forgery (SSRF) Attempt',
    threatType: 'SSRF',
    description: 'Detected SSRF payload patterns targeting internal or metadata endpoints.',
    mitigation: 'Restrict outbound requests, block internal addresses, and enforce URL allowlists.',
    attackVector: 'Server-side request endpoint abuse',
    impactAssessment: 'Potential internal network access and credential exposure.',
  },
  'SSRF Metadata Access': {
    title: 'Server Side Request Forgery (SSRF) Attempt',
    threatType: 'SSRF',
    description: 'Detected SSRF payload patterns targeting metadata endpoints.',
    mitigation: 'Restrict outbound requests, block internal addresses, and enforce URL allowlists.',
    attackVector: 'Server-side request endpoint abuse',
    impactAssessment: 'Potential internal network access and credential exposure.',
  },
  'Hardcoded Credential Exposure': {
    title: 'Hardcoded Credential Exposure Detected',
    threatType: 'Credential Exposure',
    description: 'Detected likely hardcoded or exposed secret material.',
    mitigation: 'Move secrets to a vault, rotate credentials, and scrub logs/configs.',
    attackVector: 'Credential leakage in request/config payload',
    impactAssessment: 'Potential account takeover and infrastructure compromise.',
  },
  'Remote Code Execution (RCE)': {
    title: 'Remote Code Execution (RCE) Attempt',
    threatType: 'RCE',
    description: 'Detected payloads indicative of remote code execution attempts.',
    mitigation: 'Patch vulnerable components, disable dangerous interpreters, and sanitize inputs.',
    attackVector: 'Code execution payload injection',
    impactAssessment: 'Potential full application/server compromise.',
  },
  'Recon / Scanner Indicators': {
    title: 'Reconnaissance / Scanner Activity',
    threatType: 'Recon/Scanner',
    description: 'Detected scanner tools or reconnaissance endpoint probing patterns.',
    mitigation: 'Rate-limit probing sources, monitor scan signatures, and block malicious agents.',
    attackVector: 'Automated reconnaissance and endpoint enumeration',
    impactAssessment: 'Potential precursor to targeted exploitation.',
  },
  'SQL Injection': {
    title: 'SQL Injection Attempt',
    threatType: 'SQLi',
    description: 'Detected SQL injection signatures in request input.',
    mitigation: 'Use parameterized queries and strict input validation.',
    attackVector: 'Injection via query/body parameter',
    impactAssessment: 'Potential unauthorized data access and database compromise.',
  },
  'Blind SQL Injection': {
    title: 'Blind SQL Injection Attempt',
    threatType: 'Blind SQLi',
    description: 'Detected blind SQL injection timing/conditional payload indicators.',
    mitigation: 'Use parameterized queries, suppress SQL errors, and enforce input validation.',
    attackVector: 'Timing/conditional SQL payload injection',
    impactAssessment: 'Potential stealthy extraction of database information.',
  },
  'Anomalous Request Pattern': {
    title: 'Anomalous Request Pattern Detected',
    threatType: 'Anomaly',
    description: 'Behavior deviates from baseline request patterns.',
    mitigation: 'Investigate source behavior and tune anomaly thresholds as needed.',
    attackVector: 'Behavioral anomaly in request stream',
    impactAssessment: 'Potential early-stage reconnaissance or novel exploit activity.',
  },
};

const JSON_EXPORT_COLUMNS = [
  'threat_id',
  'title',
  'threat_type',
  'severity',
  'confidence',
  'description',
  'evidence',
  'matched_patterns',
  'mitigation',
  'source_ip',
  'target_ip',
  'hostname',
  'username',
  'event_type',
  'attack_vector',
  'impact_assessment',
  'chunk',
  'created_at',
];

function safeJsonParse(value) {
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function normalizeNullable(value) {
  if (value === undefined || value === null) {
    return null;
  }

  const text = String(value).trim();
  if (!text || text === '-') {
    return null;
  }

  return text;
}

function toConfidencePercent(value) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) {
    return 0;
  }

  if (parsed <= 1) {
    return Math.max(0, Math.min(100, Math.round(parsed * 100)));
  }

  return Math.max(0, Math.min(100, Math.round(parsed)));
}

function unique(items) {
  const out = [];
  const seen = new Set();
  for (const item of items) {
    const key = String(item || '').trim();
    if (!key || seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(key);
  }
  return out;
}

function resolveMatchedPatterns(evidenceJson) {
  const evidence = safeJsonParse(evidenceJson) || {};
  const rules = Array.isArray(evidence.rules) ? evidence.rules : [];

  const patterns = unique(
    rules
      .map((rule) => rule?.evidence || rule?.ruleId)
      .filter(Boolean),
  );

  if (patterns.length > 0) {
    return patterns.join(', ');
  }

  const anomalyReasons = Array.isArray(evidence?.anomaly?.reasons) ? evidence.anomaly.reasons : [];
  if (anomalyReasons.length > 0) {
    return unique(anomalyReasons).join(', ');
  }

  return null;
}

function resolveEvidenceText(row, matchedPatterns, payload) {
  const requestText = normalizeNullable(payload?.request) || normalizeNullable(row.request);
  const method = normalizeNullable(row.method);
  const url = normalizeNullable(row.url);

  const base = requestText || [method, url].filter(Boolean).join(' ');
  if (!base) {
    return matchedPatterns || 'Detection generated from aggregated threat signals.';
  }

  if (matchedPatterns) {
    return `${base} with payload ${matchedPatterns}`;
  }

  return base;
}

function resolveMetadata(row) {
  const payload = safeJsonParse(row.raw_payload) || {};
  const threatName = String(row.threat_type || '').trim();
  const meta = THREAT_METADATA[threatName] || {
    title: threatName ? `${threatName} Detected` : 'Suspicious Activity Detected',
    threatType: threatName || 'Unknown',
    description: row.summary || 'Suspicious activity was detected by the threat pipeline.',
    mitigation: 'Review request context and apply endpoint-specific input validation controls.',
    attackVector: 'Unknown attack vector',
    impactAssessment: 'Potential security impact requires analyst triage.',
  };

  const matchedPatterns = resolveMatchedPatterns(row.evidence_json);

  return {
    payload,
    matchedPatterns,
    title: meta.title,
    threatType: meta.threatType,
    description: meta.description,
    mitigation: meta.mitigation,
    attackVector: meta.attackVector,
    impactAssessment: meta.impactAssessment,
  };
}

function deriveChunk(lineNumber, chunkSize) {
  const line = Number(lineNumber);
  if (!Number.isFinite(line) || line <= 0) {
    return 1;
  }
  return Math.max(1, Math.ceil(line / chunkSize));
}

function formatDetectionRecord(row, options = {}) {
  const chunkSize = Number.isFinite(Number(options.chunkSize)) ? Number(options.chunkSize) : 100;
  const metadata = resolveMetadata(row);

  const sourceIp =
    normalizeNullable(metadata.payload.source_ip) ||
    normalizeNullable(metadata.payload.client_ip) ||
    normalizeNullable(metadata.payload.ip) ||
    normalizeNullable(row.ip_hash);

  const targetIp =
    normalizeNullable(metadata.payload.target_ip) ||
    normalizeNullable(metadata.payload.forwarded_ip) ||
    normalizeNullable(metadata.payload.destination_ip);

  const hostname =
    normalizeNullable(metadata.payload.host) ||
    normalizeNullable(metadata.payload.hostname) ||
    normalizeNullable(metadata.payload.syslog_host);

  const username =
    normalizeNullable(metadata.payload.username) ||
    normalizeNullable(metadata.payload.auth_user);

  return {
    threat_id: row.id ?? null,
    title: metadata.title,
    threat_type: metadata.threatType,
    severity: row.severity || 'Medium',
    confidence: toConfidencePercent(row.confidence),
    description: metadata.description,
    evidence: resolveEvidenceText(row, metadata.matchedPatterns, metadata.payload),
    matched_patterns: metadata.matchedPatterns,
    mitigation: metadata.mitigation,
    source_ip: sourceIp,
    target_ip: targetIp,
    hostname,
    username,
    event_type: 'security',
    attack_vector: metadata.attackVector,
    impact_assessment: metadata.impactAssessment,
    chunk: deriveChunk(row.line_number, chunkSize),
    created_at: row.created_at || null,

    // compatibility fields
    owasp_category: row.owasp_category || null,
    mitre_technique: row.mitre_technique || null,
    source: row.source || null,
    summary: row.summary || null,
    method: row.method || null,
    status: row.status ?? null,
    url: row.url || null,
    query: row.query || null,
    user_agent: row.user_agent || null,
    source_file: row.source_file || null,
    threat_type_raw: row.threat_type || null,
  };
}

function toJsonExportRecord(formattedRecord) {
  const out = {};
  for (const key of JSON_EXPORT_COLUMNS) {
    out[key] = Object.prototype.hasOwnProperty.call(formattedRecord, key)
      ? formattedRecord[key]
      : null;
  }
  return out;
}

function formatDetectionList(rows, options = {}) {
  return rows.map((row) => formatDetectionRecord(row, options));
}

function formatDetectionJsonExport(rows, options = {}) {
  return formatDetectionList(rows, options).map((record) => toJsonExportRecord(record));
}

module.exports = {
  JSON_EXPORT_COLUMNS,
  formatDetectionRecord,
  formatDetectionList,
  formatDetectionJsonExport,
  toJsonExportRecord,
};