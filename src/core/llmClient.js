const fs = require('node:fs');
const { setTimeout: sleep } = require('node:timers/promises');

function safeJsonParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function extractJsonBlock(text) {
  const trimmed = String(text || '').trim();
  const direct = safeJsonParse(trimmed);
  if (direct) {
    return direct;
  }

  const match = trimmed.match(/\{[\s\S]*\}/);
  if (!match) {
    return null;
  }
  return safeJsonParse(match[0]);
}

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .split(/[^a-z0-9_/.:-]+/)
    .filter((token) => token.length >= 2);
}

function cosineLikeOverlap(tokensA, tokensB) {
  if (!tokensA.length || !tokensB.length) {
    return 0;
  }

  const setA = new Set(tokensA);
  let overlap = 0;
  for (const token of tokensB) {
    if (setA.has(token)) {
      overlap += 1;
    }
  }

  return overlap / Math.sqrt(setA.size * new Set(tokensB).size);
}

function toNumber(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function normalizeConfidence(value) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) {
    return 0;
  }
  if (parsed > 1) {
    return Math.max(0, Math.min(1, parsed / 100));
  }
  return Math.max(0, Math.min(1, parsed));
}

function formatEventText(event, context) {
  const ruleHints = Array.isArray(context?.ruleMatches)
    ? context.ruleMatches.map((rule) => `${rule.ruleId}:${rule.evidence || ''}`).slice(0, 5).join(' | ')
    : '';

  const parts = [
    event.request,
    event.method ? `method=${event.method}` : '',
    event.url ? `url=${event.url}` : '',
    event.query ? `query=${event.query}` : '',
    Number.isFinite(Number(event.status)) ? `status=${event.status}` : '',
    event.userAgent ? `user_agent=${event.userAgent}` : '',
    ruleHints ? `rules=${ruleHints}` : '',
    Number.isFinite(Number(context?.anomaly?.score)) ? `anomaly=${context.anomaly.score}` : '',
  ].filter(Boolean);

  return parts.join(' | ').slice(0, 2_000);
}

function normalizeFewShotExample(item) {
  if (!item || typeof item !== 'object') {
    return null;
  }

  const inputText = String(item.input_text || '').trim();
  const threatType = String(item.threat_type || '').trim();
  if (!inputText || !threatType) {
    return null;
  }

  return {
    input_text: inputText,
    threat_type: threatType,
    severity: String(item.severity || '').trim() || 'Medium',
    mitre_technique: String(item.mitre_technique || '').trim(),
    confidence: normalizeConfidence(item.confidence),
    summary: String(item.summary || '').trim(),
    _tokens: tokenize(inputText),
  };
}

class LlmClient {
  constructor(config) {
    this.endpoint = config.llmEndpoint;
    this.model = config.llmModel;
    this.timeoutMs = config.llmTimeoutMs;
    this.trainingModelPath = config.llmTrainedModelPath || '';
    this.fewShotTopK = Math.max(0, toNumber(config.llmFewShotTopK, 0));
    this.enabled = Boolean(this.endpoint);
    this._fewShotCache = {
      mtimeMs: -1,
      examples: [],
    };
  }

  loadFewShotExamples() {
    if (!this.trainingModelPath || this.fewShotTopK <= 0) {
      return [];
    }

    try {
      const stats = fs.statSync(this.trainingModelPath);
      if (this._fewShotCache.mtimeMs === stats.mtimeMs) {
        return this._fewShotCache.examples;
      }

      const payload = safeJsonParse(fs.readFileSync(this.trainingModelPath, 'utf8'));
      const examples = Array.isArray(payload?.examples)
        ? payload.examples.map(normalizeFewShotExample).filter(Boolean)
        : [];

      this._fewShotCache = {
        mtimeMs: stats.mtimeMs,
        examples,
      };

      return examples;
    } catch {
      this._fewShotCache = {
        mtimeMs: -1,
        examples: [],
      };
      return [];
    }
  }

  selectFewShotExamples(event, context) {
    const examples = this.loadFewShotExamples();
    if (!examples.length) {
      return [];
    }

    const queryText = formatEventText(event, context);
    const queryTokens = tokenize(queryText);
    if (!queryTokens.length) {
      return [];
    }

    const ranked = examples
      .map((example) => ({
        example,
        score: cosineLikeOverlap(queryTokens, example._tokens),
      }))
      .filter((entry) => entry.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, this.fewShotTopK)
      .map((entry) => entry.example);

    return ranked;
  }

  buildPrompt(event, context) {
    const prompt = [
      'You are a cybersecurity analyst.',
      'Classify this web log event into threat_type, severity, mitre_technique, confidence, summary.',
      'Return ONLY valid JSON with keys: threat_type, severity, mitre_technique, confidence, summary.',
    ];

    const fewShotExamples = this.selectFewShotExamples(event, context);
    if (fewShotExamples.length > 0) {
      prompt.push('Use these trained labeled examples as guidance:');
      for (let i = 0; i < fewShotExamples.length; i += 1) {
        const example = fewShotExamples[i];
        prompt.push(`Example ${i + 1} input: ${example.input_text}`);
        prompt.push(
          `Example ${i + 1} output: ${JSON.stringify({
            threat_type: example.threat_type,
            severity: example.severity,
            mitre_technique: example.mitre_technique,
            confidence: Number(example.confidence.toFixed(3)),
            summary: example.summary,
          })}`,
        );
      }
    }

    prompt.push(`Event: ${JSON.stringify(event)}`);
    prompt.push(`Signals: ${JSON.stringify(context)}`);
    return prompt.join('\n');
  }

  async classify(event, context) {
    if (!this.enabled) {
      return null;
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    const prompt = this.buildPrompt(event, context);

    try {
      const response = await fetch(`${this.endpoint.replace(/\/$/, '')}/api/generate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          model: this.model,
          prompt,
          stream: false,
          options: {
            temperature: 0.1,
          },
        }),
        signal: controller.signal,
      });

      if (!response.ok) {
        return null;
      }

      const payload = await response.json();
      const content = payload.response || payload.message?.content || '';
      const parsed = extractJsonBlock(content);
      if (!parsed || typeof parsed !== 'object') {
        return null;
      }

      return {
        threatType: String(parsed.threat_type || '').trim(),
        severity: String(parsed.severity || '').trim(),
        mitreTechnique: String(parsed.mitre_technique || '').trim(),
        confidence: normalizeConfidence(parsed.confidence),
        summary: String(parsed.summary || '').trim(),
      };
    } catch {
      // LLM stage is best-effort; pipeline should continue.
      await sleep(1);
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }
}

module.exports = {
  LlmClient,
};
