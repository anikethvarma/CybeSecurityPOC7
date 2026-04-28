const fs = require('node:fs');
const path = require('node:path');
const { readRecords } = require('../utils/csv');
const { normalizeEvent } = require('./pipeline');
const {
  buildAnomalyModel,
  createAnomalyFeatureState,
  extractAnomalyFeatures,
  loadAnomalyModel,
  scoreFeatureVector,
  writeAnomalyModel,
} = require('./anomalyModel');

function toEventFromDbRow(row) {
  return {
    sourceFile: row.source_file || 'database',
    lineNumber: Number(row.line_number || 0),
    timestamp: row.timestamp || new Date().toISOString(),
    ipHash: String(row.ip_hash || 'unknown'),
    method: String(row.method || 'GET').toUpperCase(),
    url: String(row.url || '/'),
    query: String(row.query || ''),
    request: String(row.request || ''),
    status: Number(row.status || 0),
    userAgent: String(row.user_agent || ''),
    responseBytes: Number(row.response_bytes || 0),
    rawPayload: String(row.raw_payload || ''),
  };
}

function selectTop(items, maxItems, key) {
  return [...items]
    .sort((a, b) => b[key] - a[key])
    .slice(0, maxItems);
}

class AnomalyModelTrainer {
  constructor({
    db = null,
    modelPath,
    piiSalt,
    thresholdQuantile = 0.97,
    predictOutputDir = path.join(process.cwd(), 'data', 'output'),
  }) {
    this.db = db;
    this.modelPath = modelPath;
    this.piiSalt = piiSalt;
    this.thresholdQuantile = thresholdQuantile;
    this.predictOutputDir = predictOutputDir;
  }

  async collectNormalizedEventsFromFile(filePath) {
    const resolvedFile = path.resolve(filePath);
    const events = [];
    for await (const rawRecord of readRecords(resolvedFile)) {
      events.push(
        normalizeEvent(rawRecord, {
          sourceFile: resolvedFile,
          piiSalt: this.piiSalt,
        }),
      );
    }
    return events;
  }

  buildFeatureVectors(events) {
    const state = createAnomalyFeatureState();
    return events.map((event) => extractAnomalyFeatures(event, state));
  }

  async trainFromFile(filePath, options = {}) {
    const events = await this.collectNormalizedEventsFromFile(filePath);
    if (events.length < 25) {
      throw new Error('Need at least 25 events to train anomaly model from file.');
    }

    const featureVectors = this.buildFeatureVectors(events);
    const model = buildAnomalyModel(featureVectors, {
      thresholdQuantile: options.thresholdQuantile ?? this.thresholdQuantile,
    });

    model.training_source = path.resolve(filePath);
    model.training_type = 'file';

    const outputPath = writeAnomalyModel(options.outputPath || this.modelPath, model);

    return {
      filePath: outputPath,
      trainingSamples: model.training_samples,
      threshold: model.threshold,
      thresholdQuantile: model.threshold_quantile,
      trainingScoreStats: model.training_score_stats,
    };
  }

  async trainFromDatabase(options = {}) {
    if (!this.db || typeof this.db.getEvents !== 'function') {
      throw new Error('Database instance with getEvents() is required for training from database.');
    }

    const limit = Number.isFinite(options.limit) ? options.limit : 50_000;
    const suspicious = options.suspicious ?? 0;
    const rows = this.db.getEvents({
      limit: Math.max(1, limit),
      suspicious,
    });

    const events = [...rows].reverse().map(toEventFromDbRow);
    if (events.length < 25) {
      throw new Error('Need at least 25 events to train anomaly model from database.');
    }

    const featureVectors = this.buildFeatureVectors(events);
    const model = buildAnomalyModel(featureVectors, {
      thresholdQuantile: options.thresholdQuantile ?? this.thresholdQuantile,
    });

    model.training_source = 'database';
    model.training_type = 'db';
    model.db_filter = {
      suspicious,
      limit: Math.max(1, limit),
    };

    const outputPath = writeAnomalyModel(options.outputPath || this.modelPath, model);

    return {
      filePath: outputPath,
      trainingSamples: model.training_samples,
      threshold: model.threshold,
      thresholdQuantile: model.threshold_quantile,
      trainingScoreStats: model.training_score_stats,
    };
  }

  async predictFile(filePath, options = {}) {
    const model = loadAnomalyModel(options.modelPath || this.modelPath);
    if (!model) {
      throw new Error('Anomaly model not found or invalid. Train first with train-anomaly.');
    }

    const events = await this.collectNormalizedEventsFromFile(filePath);
    if (!events.length) {
      throw new Error('Input file has no events to score.');
    }

    const state = createAnomalyFeatureState();
    const threshold = Number.isFinite(model.threshold) ? Number(model.threshold) : 0.65;
    const scored = events.map((event) => {
      const features = extractAnomalyFeatures(event, state);
      const result = scoreFeatureVector(features, model);
      return {
        line_number: event.lineNumber,
        timestamp: event.timestamp,
        method: event.method,
        url: event.url,
        query: event.query,
        status: event.status,
        score: result.score,
        reasons: result.reasons,
        is_anomaly: result.score >= threshold,
      };
    });

    const anomalies = scored.filter((item) => item.is_anomaly);
    const maxItems = Number.isFinite(options.maxItems) ? Math.max(1, options.maxItems) : 200;
    const topCandidates = selectTop(scored, maxItems, 'score');
    const topAnomalies = selectTop(anomalies, maxItems, 'score');

    const outputPayload = {
      generated_at: new Date().toISOString(),
      model_path: path.resolve(options.modelPath || this.modelPath),
      model_threshold: threshold,
      source_file: path.resolve(filePath),
      processed_events: scored.length,
      anomalies_count: anomalies.length,
      top_anomalies: topAnomalies,
      top_candidates: topCandidates,
    };

    const outputDir = options.outputDir || this.predictOutputDir;
    fs.mkdirSync(outputDir, { recursive: true });
    const basename = path.basename(filePath, path.extname(filePath));
    const outputPath = path.join(outputDir, `anomaly-predictions-${basename}.json`);
    fs.writeFileSync(outputPath, JSON.stringify(outputPayload, null, 2), 'utf8');

    return {
      outputPath,
      processedEvents: scored.length,
      anomaliesCount: anomalies.length,
      modelThreshold: threshold,
    };
  }
}

module.exports = {
  AnomalyModelTrainer,
};
