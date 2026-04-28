const { resolveMitreTechnique } = require('./mitreMap');

const SEVERITY_ORDER = ['Low', 'Medium', 'High', 'Critical'];

function normalizeSeverity(value) {
  const normalized = String(value || '').trim();
  const match = SEVERITY_ORDER.find((entry) => entry.toLowerCase() === normalized.toLowerCase());
  return match || null;
}

function maxSeverity(a, b) {
  if (!a) {
    return b || 'Low';
  }
  if (!b) {
    return a;
  }
  return SEVERITY_ORDER.indexOf(a) >= SEVERITY_ORDER.indexOf(b) ? a : b;
}

function promoteSeverity(severity) {
  const idx = SEVERITY_ORDER.indexOf(severity);
  if (idx < 0 || idx === SEVERITY_ORDER.length - 1) {
    return severity;
  }
  return SEVERITY_ORDER[idx + 1];
}

function inferThreatFromBehavior(event) {
  const url = String(event.url || '').toLowerCase();
  const status = Number(event.status || 0);

  if ((url.includes('/login') || url.includes('/auth')) && (status === 401 || status === 403)) {
    return {
      threatType: 'Authentication Failures',
      owaspCategory: 'A07: Identification and Authentication Failures',
      severity: 'Medium',
    };
  }

  return {
    threatType: 'Anomalous Request Pattern',
    owaspCategory: 'A09: Security Logging and Monitoring Failures',
    severity: 'Medium',
  };
}

function determineSource({ hasRule, hasAnomaly, hasLlm }) {
  if (hasRule && hasAnomaly && hasLlm) {
    return 'hybrid';
  }
  if (hasRule && hasLlm) {
    return 'signature+llm';
  }
  if (hasAnomaly && hasLlm) {
    return 'ml+llm';
  }
  if (hasRule && hasAnomaly) {
    return 'signature+ml';
  }
  if (hasRule) {
    return 'signature';
  }
  if (hasAnomaly) {
    return 'ml';
  }
  if (hasLlm) {
    return 'llm';
  }
  return 'unknown';
}

function buildDetection({ event, ruleMatches, anomaly, llmResult, anomalyThreshold }) {
  const hasRule = ruleMatches.length > 0;
  const hasAnomaly = anomaly.score >= anomalyThreshold;
  const hasLlm = Boolean(llmResult);

  if (!hasRule && !hasAnomaly && !hasLlm) {
    return null;
  }

  const primaryRule = hasRule ? ruleMatches[0] : null;
  const behaviorInference = !hasRule ? inferThreatFromBehavior(event) : null;

  const threatType =
    primaryRule?.threatType || llmResult?.threatType || behaviorInference?.threatType || 'Suspicious Activity';

  const owaspCategory =
    primaryRule?.owaspCategory || behaviorInference?.owaspCategory || 'A09: Security Logging and Monitoring Failures';

  let severity = primaryRule?.severity || behaviorInference?.severity || 'Medium';
  severity = maxSeverity(severity, normalizeSeverity(llmResult?.severity));

  if (anomaly.score >= 0.9) {
    severity = promoteSeverity(severity);
  }

  const mitreTechnique =
    llmResult?.mitreTechnique ||
    primaryRule?.mitreTechnique ||
    resolveMitreTechnique({ threatType, owaspCategory });

  let confidence = 0.4;
  if (hasRule) {
    confidence += 0.35;
  }
  if (hasAnomaly) {
    confidence += Math.min(0.3, anomaly.score * 0.25);
  }
  if (hasLlm && Number.isFinite(llmResult.confidence)) {
    confidence = Math.max(confidence, Math.min(0.99, Number(llmResult.confidence)));
  }

  const summaryParts = [
    hasRule ? `Rule matched: ${primaryRule.ruleId}` : null,
    hasAnomaly ? `Anomaly score ${anomaly.score}` : null,
    llmResult?.summary || null,
  ].filter(Boolean);

  return {
    threatType,
    owaspCategory,
    mitreTechnique,
    severity,
    confidence: Number(Math.min(0.99, confidence).toFixed(3)),
    source: determineSource({ hasRule, hasAnomaly, hasLlm }),
    summary: summaryParts.join(' | '),
    evidence: {
      rules: ruleMatches,
      anomaly,
      llm: llmResult,
    },
  };
}

module.exports = {
  buildDetection,
};