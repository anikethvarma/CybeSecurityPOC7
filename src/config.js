const path = require('node:path');

function parseNumber(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function loadConfig(overrides = {}) {
  const rootDir = process.cwd();
  const inputDir = overrides.inputDir || process.env.INPUT_DIR || path.join(rootDir, 'data', 'input');
  const dbPath = overrides.dbPath || process.env.DB_PATH || path.join(rootDir, 'data', 'threat_detection.db');
  const outputDir = overrides.outputDir || process.env.OUTPUT_DIR || path.join(rootDir, 'data', 'output');
  const anomalyModelPath =
    overrides.anomalyModelPath ||
    process.env.ANOMALY_MODEL_PATH ||
    path.join(rootDir, 'data', 'models', 'anomaly_model.json');
  const llmTrainedModelPath =
    overrides.llmTrainedModelPath ||
    process.env.LLM_TRAINED_MODEL_PATH ||
    path.join(rootDir, 'data', 'models', 'llm_fewshot_model.json');

  return {
    inputDir,
    dbPath,
    outputDir,
    apiPort: parseNumber(overrides.apiPort || process.env.API_PORT, 8080),
    scanIntervalMs: parseNumber(overrides.scanIntervalMs || process.env.SCAN_INTERVAL_MS, 15_000),
    batchSize: parseNumber(overrides.batchSize || process.env.BATCH_SIZE, 10_000),
    anomalyThreshold: parseNumber(overrides.anomalyThreshold || process.env.ANOMALY_THRESHOLD, 0.65),
    anomalyModelPath,
    anomalyTrainQuantile: parseNumber(
      overrides.anomalyTrainQuantile || process.env.ANOMALY_TRAIN_QUANTILE,
      0.97,
    ),
    anomalyTrainSourceLimit: parseNumber(
      overrides.anomalyTrainSourceLimit || process.env.ANOMALY_TRAIN_SOURCE_LIMIT,
      50_000,
    ),
    anomalyTrainDbSuspicious: parseNumber(
      overrides.anomalyTrainDbSuspicious || process.env.ANOMALY_TRAIN_DB_SUSPICIOUS,
      0,
    ),
    anomalyPredictMaxItems: parseNumber(
      overrides.anomalyPredictMaxItems || process.env.ANOMALY_PREDICT_MAX_ITEMS,
      200,
    ),
    piiSalt: overrides.piiSalt || process.env.PII_SALT || 'change-me-in-production',
    llmEndpoint: overrides.llmEndpoint || process.env.LLM_ENDPOINT || '',
    llmModel: overrides.llmModel || process.env.LLM_MODEL || 'llama3.1:latest',
    llmTimeoutMs: parseNumber(overrides.llmTimeoutMs || process.env.LLM_TIMEOUT_MS, 15_000),
    llmTrainedModelPath,
    llmFewShotTopK: parseNumber(overrides.llmFewShotTopK || process.env.LLM_FEWSHOT_TOP_K, 3),
    llmTrainSourceLimit: parseNumber(
      overrides.llmTrainSourceLimit || process.env.LLM_TRAIN_SOURCE_LIMIT,
      5_000,
    ),
    llmTrainMaxExamplesPerThreat: parseNumber(
      overrides.llmTrainMaxExamplesPerThreat || process.env.LLM_TRAIN_MAX_PER_THREAT,
      20,
    ),
    processExistingOnStart:
      String(overrides.processExistingOnStart ?? process.env.PROCESS_EXISTING_ON_START ?? 'true').toLowerCase() === 'true',
    jsonExportEnabled:
      String(overrides.jsonExportEnabled ?? process.env.JSON_EXPORT_ENABLED ?? 'true').toLowerCase() !== 'false',
  };
}

module.exports = {
  loadConfig,
};
