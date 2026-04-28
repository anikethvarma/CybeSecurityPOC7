const fs = require('node:fs');
const {
  createAnomalyFeatureState,
  extractAnomalyFeatures,
  loadAnomalyModel,
  scoreFeatureVector,
} = require('./anomalyModel');

function clamp01(value) {
  if (value < 0) {
    return 0;
  }
  if (value > 1) {
    return 1;
  }
  return value;
}

class AnomalyScorer {
  constructor(options = {}) {
    this.requestBurstThreshold = options.requestBurstThreshold ?? 60;
    this.errorBurstThreshold = options.errorBurstThreshold ?? 25;
    this.defaultThreshold = Number.isFinite(options.defaultThreshold) ? options.defaultThreshold : 0.65;
    this.modelPath = options.modelPath || '';
    this.modelReloadIntervalMs = Number.isFinite(options.modelReloadIntervalMs)
      ? options.modelReloadIntervalMs
      : 10_000;
    this.state = createAnomalyFeatureState();

    this.model = null;
    this.modelMtimeMs = -1;
    this.lastModelCheck = 0;
    this.loadModel(true);
  }

  loadModel(force = false) {
    if (!this.modelPath) {
      this.model = null;
      this.modelMtimeMs = -1;
      this.lastModelCheck = Date.now();
      return;
    }

    const now = Date.now();
    if (!force && now - this.lastModelCheck < this.modelReloadIntervalMs) {
      return;
    }
    this.lastModelCheck = now;

    try {
      const stats = fs.statSync(this.modelPath);
      if (this.model && stats.mtimeMs === this.modelMtimeMs) {
        return;
      }
      this.model = loadAnomalyModel(this.modelPath);
      this.modelMtimeMs = stats.mtimeMs;
    } catch {
      this.model = null;
      this.modelMtimeMs = -1;
    }
  }

  reset() {
    this.state = createAnomalyFeatureState();
    this.loadModel(true);
  }

  scoreHeuristic(event, features) {
    const status = Number(event.status || 0);
    const method = String(event.method || '').toUpperCase();
    const reasons = [];
    let score = 0;

    if (status >= 500) {
      score += 0.3;
      reasons.push('server_error_status');
    }

    if (status === 401 || status === 403) {
      score += 0.2;
      reasons.push('auth_failure_status');
    }

    const ipCount = Math.expm1(features.ip_request_count_log);
    if (ipCount > this.requestBurstThreshold) {
      score += 0.35;
      reasons.push('ip_request_burst');
    }

    if (features.ip_error_ratio >= 0.4 && ipCount > 10) {
      score += 0.2;
      reasons.push('ip_error_ratio');
    }

    if (features.method_is_other > 0 || !['GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'].includes(method)) {
      score += 0.2;
      reasons.push('unusual_method');
    }

    if (Math.expm1(features.url_length_log) > 150) {
      score += 0.2;
      reasons.push('long_url');
    }

    if (features.query_param_count >= 8) {
      score += 0.2;
      reasons.push('excessive_query_params');
    }

    if (Math.expm1(features.url_request_count_log) > 500) {
      score += 0.15;
      reasons.push('single_url_hotspot');
    }

    return {
      score: Number(clamp01(score).toFixed(3)),
      reasons,
      threshold: this.defaultThreshold,
      source: 'heuristic',
    };
  }

  score(event) {
    const features = extractAnomalyFeatures(event, this.state);
    this.loadModel();

    if (this.model) {
      const scored = scoreFeatureVector(features, this.model);
      return {
        score: scored.score,
        reasons: scored.reasons,
        threshold: Number.isFinite(this.model.threshold) ? Number(this.model.threshold) : this.defaultThreshold,
        source: 'trained_model',
      };
    }

    return this.scoreHeuristic(event, features);
  }
}

module.exports = {
  AnomalyScorer,
};
