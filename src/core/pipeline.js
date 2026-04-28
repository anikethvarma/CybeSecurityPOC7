const fs = require('node:fs');
const path = require('node:path');
const { readRecords } = require('../utils/csv');
const { decodeRawLogLine, looksLikeRawLogLine } = require('../utils/logDecoder');
const { hashValue } = require('../utils/hash');
const logger = require('../utils/logger');
const { matchOwaspRules } = require('./owaspRules');
const { AnomalyScorer } = require('./anomalyScorer');
const { LlmClient } = require('./llmClient');
const { buildDetection } = require('./classifier');
const { exportDetectionsJson } = require('./exporter');

const RAW_LOG_FIELDS = [
  'logevent',
  'raw_log',
  'raw',
  'event',
  'line',
  'payload',
  'msg',
  'message',
  'log',
];

function toInteger(value, fallback = 0) {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function pick(record, keys) {
  for (const key of keys) {
    if (record[key] !== undefined && record[key] !== '') {
      return String(record[key]);
    }
  }
  return '';
}

function parseRequest(rawRequest) {
  const request = String(rawRequest || '').trim();
  if (!request) {
    return { method: '', url: '', protocol: '' };
  }

  const parts = request.split(/\s+/);
  if (parts.length >= 2) {
    return {
      method: parts[0],
      url: parts[1],
      protocol: parts.slice(2).join(' '),
    };
  }

  return {
    method: '',
    url: request,
    protocol: '',
  };
}

function splitUrl(urlValue) {
  const value = String(urlValue || '');
  const [url, query = ''] = value.split('?');
  return {
    url: url || '/',
    query,
  };
}

function enrichWithDecodedRawLog(raw) {
  const rawLogText = pick(raw, RAW_LOG_FIELDS);
  if (!rawLogText) {
    return raw;
  }

  const looksRaw = looksLikeRawLogLine(rawLogText) || /\bHTTP\/[0-9.]+\b/.test(rawLogText);
  if (!looksRaw) {
    return raw;
  }

  const decoded = decodeRawLogLine(rawLogText);
  if (!decoded) {
    return raw;
  }

  return {
    ...decoded,
    ...raw,
  };
}

function normalizeEvent(raw, context) {
  const normalizedRaw = enrichWithDecodedRawLog(raw);
  const rawRequest = pick(normalizedRaw, ['request', 'http_request', 'message', 'logevent', 'raw_line']);
  const parsedRequest = parseRequest(rawRequest);

  const method = pick(normalizedRaw, ['method', 'http_method']) || parsedRequest.method;
  const rawUrl =
    pick(normalizedRaw, ['url', 'path', 'endpoint', 'request_uri']) || parsedRequest.url || '/';
  const urlParts = splitUrl(rawUrl);

  const ipRaw = pick(normalizedRaw, ['client_ip', 'ip', 'remote_addr', 'source_ip', 'src_ip']) || '0.0.0.0';

  return {
    sourceFile: context.sourceFile,
    lineNumber: Number(normalizedRaw.__line || 0),
    timestamp:
      pick(normalizedRaw, ['timestamp', '@timestamp', 'time', 'date', 'syslog_timestamp']) ||
      new Date().toISOString(),
    ipHash: hashValue(ipRaw, context.piiSalt),
    method: String(method || 'GET').toUpperCase(),
    url: urlParts.url,
    query: urlParts.query,
    request: rawRequest,
    status: toInteger(pick(normalizedRaw, ['status', 'status_code', 'http_status']), 0),
    userAgent: pick(normalizedRaw, ['user_agent', 'ua', 'http_user_agent']),
    responseBytes: toInteger(pick(normalizedRaw, ['response_bytes', 'bytes', 'size']), 0),
    rawPayload: JSON.stringify(normalizedRaw),
  };
}

class ThreatPipeline {
  constructor({ db, config }) {
    this.db = db;
    this.config = config;
    this.anomalyScorer = new AnomalyScorer({
      modelPath: config.anomalyModelPath,
      defaultThreshold: config.anomalyThreshold,
    });
    this.llmClient = new LlmClient(config);
    this.activeRuns = new Set();
  }

  async processFile(filePath) {
    const resolvedFile = path.resolve(filePath);
    let stats = null;

    try {
      stats = fs.statSync(resolvedFile);
    } catch (error) {
      logger.error('Failed to stat input file', { file: resolvedFile, error: error.message });
      return null;
    }

    if (this.activeRuns.has(resolvedFile)) {
      logger.warn('Skipping file because processing is already in progress', { file: resolvedFile });
      return null;
    }

    if (stats && this.db.isFileProcessed(resolvedFile, stats.size, stats.mtimeMs)) {
      logger.info('Skipping file because it was already processed', {
        file: resolvedFile,
        size: stats.size,
        mtime: stats.mtimeMs,
      });
      return {
        runId: null,
        processed: 0,
        detections: 0,
        status: 'SKIPPED',
        reason: 'already_processed',
      };
    }

    this.activeRuns.add(resolvedFile);
    const runId = this.db.beginRun(resolvedFile);

    this.anomalyScorer.reset();
    let processed = 0;
    let detections = 0;

    logger.info('Pipeline run started', { runId, file: resolvedFile });

    try {
      for await (const rawRecord of readRecords(resolvedFile)) {
        const event = normalizeEvent(rawRecord, {
          sourceFile: resolvedFile,
          piiSalt: this.config.piiSalt,
        });

        const ruleMatches = matchOwaspRules(event);
        const anomaly = this.anomalyScorer.score(event);
        const effectiveAnomalyThreshold =
          Number.isFinite(Number(anomaly.threshold)) ? Number(anomaly.threshold) : this.config.anomalyThreshold;

        let llmResult = null;
        if ((ruleMatches.length > 0 || anomaly.score >= effectiveAnomalyThreshold) && this.llmClient.enabled) {
          llmResult = await this.llmClient.classify(event, {
            ruleMatches,
            anomaly,
          });
        }

        const detection = buildDetection({
          event,
          ruleMatches,
          anomaly,
          llmResult,
          anomalyThreshold: effectiveAnomalyThreshold,
        });

        event.runId = runId;
        event.anomalyScore = anomaly.score;
        event.suspicious = detection ? 1 : 0;

        const eventId = this.db.insertEvent(event);

        if (detection) {
          this.db.insertDetection({
            ...detection,
            runId,
            eventId,
          });
          detections += 1;
        }

        processed += 1;

        if (processed % this.config.batchSize === 0) {
          logger.info('Processed batch', { runId, processed, detections });
        }
      }

      this.db.completeRun(runId, 'COMPLETED', processed, detections, null);
      if (stats) {
        this.db.recordProcessedFile(resolvedFile, stats.size, stats.mtimeMs, runId);
      }

      let exportFilePath = null;
      if (this.config.jsonExportEnabled) {
        try {
          const rows = this.db.getDetectionsByRun(runId);
          const exportInfo = exportDetectionsJson({
            outputDir: this.config.outputDir,
            runId,
            sourceFile: resolvedFile,
            rows,
            chunkSize: 100,
          });

          exportFilePath = exportInfo.filePath;
          logger.info('Detection JSON export written', {
            runId,
            file: exportInfo.filePath,
            count: exportInfo.count,
          });
        } catch (exportError) {
          logger.error('Detection export failed', { runId, error: exportError.message });
        }
      }

      logger.info('Pipeline run completed', { runId, processed, detections });

      return {
        runId,
        processed,
        detections,
        status: 'COMPLETED',
        export_file: exportFilePath,
      };
    } catch (error) {
      this.db.completeRun(runId, 'FAILED', processed, detections, error.message);
      logger.error('Pipeline run failed', { runId, error: error.message });
      throw error;
    } finally {
      this.activeRuns.delete(resolvedFile);
    }
  }
}

module.exports = {
  ThreatPipeline,
  normalizeEvent,
};
