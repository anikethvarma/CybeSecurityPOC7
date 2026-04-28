const fs = require('node:fs');
const path = require('node:path');

const COMMON_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']);

const FEATURE_KEYS = [
  'ip_request_count_log',
  'ip_error_ratio',
  'url_request_count_log',
  'url_length_log',
  'query_length_log',
  'query_param_count',
  'path_depth',
  'encoded_ratio',
  'special_ratio',
  'digit_ratio',
  'request_length_log',
  'response_bytes_log',
  'status_4xx',
  'status_5xx',
  'method_is_post',
  'method_is_other',
  'user_agent_missing',
  'user_agent_length_log',
];

const FEATURE_LABELS = {
  ip_request_count_log: 'ip_request_burst',
  ip_error_ratio: 'ip_error_ratio',
  url_request_count_log: 'single_url_hotspot',
  url_length_log: 'long_url',
  query_length_log: 'long_query',
  query_param_count: 'excessive_query_params',
  path_depth: 'deep_path_access',
  encoded_ratio: 'encoded_payload_density',
  special_ratio: 'special_character_density',
  digit_ratio: 'high_digit_density',
  request_length_log: 'long_request_line',
  response_bytes_log: 'response_size_deviation',
  status_4xx: 'client_error_status',
  status_5xx: 'server_error_status',
  method_is_post: 'high_risk_method_post',
  method_is_other: 'unusual_method',
  user_agent_missing: 'missing_user_agent',
  user_agent_length_log: 'unusual_user_agent_length',
};

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

function safeNumber(value, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function countQueryParams(query) {
  const normalized = String(query || '').trim();
  if (!normalized) {
    return 0;
  }
  return normalized.split('&').filter(Boolean).length;
}

function countSpecialChars(text) {
  const match = String(text || '').match(/[<>{}"'`;|()\\]/g);
  return match ? match.length : 0;
}

function countDigits(text) {
  const match = String(text || '').match(/\d/g);
  return match ? match.length : 0;
}

function countEncodedTokens(text) {
  const match = String(text || '').match(/%[0-9a-fA-F]{2}/g);
  return match ? match.length : 0;
}

function pathDepth(url) {
  const normalized = String(url || '').split('?')[0];
  return normalized.split('/').filter(Boolean).length;
}

function buildEventRequest(event) {
  if (event.request) {
    return String(event.request);
  }
  const method = String(event.method || '').toUpperCase();
  const url = String(event.url || '/');
  const query = String(event.query || '');
  const withQuery = query ? `${url}?${query}` : url;
  return `${method} ${withQuery}`.trim();
}

function createAnomalyFeatureState() {
  return {
    ipCounts: new Map(),
    ipErrorCounts: new Map(),
    urlCounts: new Map(),
  };
}

function extractAnomalyFeatures(event, state) {
  const runtimeState = state || createAnomalyFeatureState();
  const ip = String(event.ipHash || 'unknown');
  const url = String(event.url || '/');
  const query = String(event.query || '');
  const method = String(event.method || '').toUpperCase();
  const status = safeNumber(event.status, 0);
  const responseBytes = safeNumber(event.responseBytes, 0);
  const userAgent = String(event.userAgent || '');
  const requestLine = buildEventRequest(event);
  const combinedUrl = `${url}${query ? `?${query}` : ''}`;

  const ipCount = (runtimeState.ipCounts.get(ip) || 0) + 1;
  runtimeState.ipCounts.set(ip, ipCount);

  const currentErrorCount =
    status >= 400 ? (runtimeState.ipErrorCounts.get(ip) || 0) + 1 : runtimeState.ipErrorCounts.get(ip) || 0;
  runtimeState.ipErrorCounts.set(ip, currentErrorCount);

  const urlCount = (runtimeState.urlCounts.get(url) || 0) + 1;
  runtimeState.urlCounts.set(url, urlCount);

  const queryParams = countQueryParams(query);
  const encodedCount = countEncodedTokens(combinedUrl);
  const specialCount = countSpecialChars(combinedUrl);
  const digitCount = countDigits(combinedUrl);
  const normalizedLength = Math.max(1, combinedUrl.length);

  return {
    ip_request_count_log: Math.log1p(ipCount),
    ip_error_ratio: currentErrorCount / ipCount,
    url_request_count_log: Math.log1p(urlCount),
    url_length_log: Math.log1p(url.length),
    query_length_log: Math.log1p(query.length),
    query_param_count: queryParams,
    path_depth: pathDepth(url),
    encoded_ratio: encodedCount / normalizedLength,
    special_ratio: specialCount / normalizedLength,
    digit_ratio: digitCount / normalizedLength,
    request_length_log: Math.log1p(requestLine.length),
    response_bytes_log: Math.log1p(Math.max(0, responseBytes)),
    status_4xx: status >= 400 && status < 500 ? 1 : 0,
    status_5xx: status >= 500 ? 1 : 0,
    method_is_post: method === 'POST' ? 1 : 0,
    method_is_other: COMMON_METHODS.has(method) ? 0 : 1,
    user_agent_missing: userAgent ? 0 : 1,
    user_agent_length_log: Math.log1p(userAgent.length),
  };
}

function percentile(values, p) {
  if (!values.length) {
    return 0;
  }
  const sorted = [...values].sort((a, b) => a - b);
  const rank = clamp(p, 0, 1) * (sorted.length - 1);
  const low = Math.floor(rank);
  const high = Math.ceil(rank);
  if (low === high) {
    return sorted[low];
  }
  const weight = rank - low;
  return sorted[low] * (1 - weight) + sorted[high] * weight;
}

function toScore(avgAbsZ) {
  const normalized = Math.max(0, avgAbsZ);
  const score = 1 - Math.exp(-normalized / 2.5);
  return Number(clamp(score, 0, 1).toFixed(3));
}

function normalizeFeatureVector(vector) {
  const out = {};
  for (const key of FEATURE_KEYS) {
    out[key] = safeNumber(vector[key], 0);
  }
  return out;
}

function collectFeatureStats(featureVectors) {
  const count = featureVectors.length;
  const sums = {};
  const sumSquares = {};

  for (const key of FEATURE_KEYS) {
    sums[key] = 0;
    sumSquares[key] = 0;
  }

  for (const vector of featureVectors) {
    for (const key of FEATURE_KEYS) {
      const value = safeNumber(vector[key], 0);
      sums[key] += value;
      sumSquares[key] += value * value;
    }
  }

  const stats = {};
  for (const key of FEATURE_KEYS) {
    const mean = sums[key] / count;
    const variance = Math.max(0, sumSquares[key] / count - mean * mean);
    const std = Math.max(1e-6, Math.sqrt(variance));
    stats[key] = {
      mean: Number(mean.toFixed(8)),
      std: Number(std.toFixed(8)),
    };
  }

  return stats;
}

function scoreFeatureVector(featureVector, model) {
  const stats = model?.feature_stats || {};
  const vector = normalizeFeatureVector(featureVector);
  const contributions = [];
  let totalAbsZ = 0;

  for (const key of FEATURE_KEYS) {
    const featureStats = stats[key];
    if (!featureStats) {
      continue;
    }

    const mean = safeNumber(featureStats.mean, 0);
    const std = Math.max(1e-6, safeNumber(featureStats.std, 1));
    const z = Math.abs((vector[key] - mean) / std);
    totalAbsZ += z;
    contributions.push({
      key,
      reason: FEATURE_LABELS[key] || key,
      z_score: Number(z.toFixed(3)),
      value: Number(vector[key].toFixed(6)),
    });
  }

  const avgAbsZ = contributions.length > 0 ? totalAbsZ / contributions.length : 0;
  const score = toScore(avgAbsZ);
  const reasons = contributions
    .filter((entry) => entry.z_score >= 2)
    .sort((a, b) => b.z_score - a.z_score)
    .slice(0, 5)
    .map((entry) => entry.reason);

  return {
    score,
    reasons,
    contributions,
    avg_abs_z: Number(avgAbsZ.toFixed(6)),
  };
}

function buildAnomalyModel(featureVectors, options = {}) {
  if (!Array.isArray(featureVectors) || featureVectors.length < 25) {
    throw new Error('Anomaly model training requires at least 25 normalized events.');
  }

  const normalizedVectors = featureVectors.map(normalizeFeatureVector);
  const featureStats = collectFeatureStats(normalizedVectors);
  const quantile = clamp(safeNumber(options.thresholdQuantile, 0.97), 0.5, 0.999);

  const baseModel = {
    schema_version: 1,
    model_type: 'statistical_zscore_v1',
    created_at: new Date().toISOString(),
    training_samples: normalizedVectors.length,
    feature_keys: FEATURE_KEYS,
    feature_stats: featureStats,
    threshold_quantile: quantile,
    threshold: 0.65,
  };

  const trainScores = normalizedVectors.map((vector) => scoreFeatureVector(vector, baseModel).score);
  const learnedThreshold = percentile(trainScores, quantile);
  baseModel.threshold = Number(clamp(learnedThreshold, 0.35, 0.98).toFixed(3));
  baseModel.training_score_stats = {
    min: Number(Math.min(...trainScores).toFixed(3)),
    p50: Number(percentile(trainScores, 0.5).toFixed(3)),
    p90: Number(percentile(trainScores, 0.9).toFixed(3)),
    p95: Number(percentile(trainScores, 0.95).toFixed(3)),
    p99: Number(percentile(trainScores, 0.99).toFixed(3)),
    max: Number(Math.max(...trainScores).toFixed(3)),
  };

  return baseModel;
}

function writeAnomalyModel(modelPath, modelPayload) {
  const resolved = path.resolve(modelPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, JSON.stringify(modelPayload, null, 2), 'utf8');
  return resolved;
}

function loadAnomalyModel(modelPath) {
  if (!modelPath) {
    return null;
  }

  try {
    const resolved = path.resolve(modelPath);
    const payload = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    if (!payload || payload.model_type !== 'statistical_zscore_v1' || !payload.feature_stats) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

module.exports = {
  FEATURE_KEYS,
  buildAnomalyModel,
  createAnomalyFeatureState,
  extractAnomalyFeatures,
  loadAnomalyModel,
  scoreFeatureVector,
  writeAnomalyModel,
};
