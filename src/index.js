const path = require('node:path');
const { loadConfig } = require('./config');
const { ThreatDatabase } = require('./core/database');
const { ThreatPipeline } = require('./core/pipeline');
const { DirectoryWatcher } = require('./core/watcher');
const { LlmFewShotTrainer } = require('./core/llmTrainer');
const { AnomalyModelTrainer } = require('./core/anomalyTrainer');
const { createApiServer } = require('./http/server');
const logger = require('./utils/logger');

async function runProcessCommand(pipeline, targetFile) {
  if (!targetFile) {
    throw new Error('Usage: node src/index.js process <path-to-csv>');
  }

  const result = await pipeline.processFile(path.resolve(targetFile));
  logger.info('Process command completed', result || {});
}

async function runTrainCommand({ trainer, targetFile, sourceLimit }) {
  let result;
  if (targetFile) {
    result = await trainer.trainFromFile(path.resolve(targetFile));
  } else {
    result = await trainer.trainFromDatabase({ limit: sourceLimit });
  }

  logger.info('LLM few-shot training completed', {
    output_model: result.filePath,
    total_examples: result.totalExamples,
    threat_distribution: result.threatDistribution,
  });
}

async function runAnomalyTrainCommand({ trainer, targetFile, config }) {
  let result;
  if (targetFile) {
    result = await trainer.trainFromFile(path.resolve(targetFile), {
      thresholdQuantile: config.anomalyTrainQuantile,
    });
  } else {
    result = await trainer.trainFromDatabase({
      limit: config.anomalyTrainSourceLimit,
      suspicious: config.anomalyTrainDbSuspicious,
      thresholdQuantile: config.anomalyTrainQuantile,
    });
  }

  logger.info('Anomaly model training completed', {
    output_model: result.filePath,
    training_samples: result.trainingSamples,
    threshold: result.threshold,
    threshold_quantile: result.thresholdQuantile,
    training_score_stats: result.trainingScoreStats,
  });
}

async function runAnomalyPredictCommand({ trainer, targetFile, config }) {
  if (!targetFile) {
    throw new Error('Usage: node src/index.js predict-anomaly <path-to-log-or-csv>');
  }

  const result = await trainer.predictFile(path.resolve(targetFile), {
    maxItems: config.anomalyPredictMaxItems,
    outputDir: config.outputDir,
  });

  logger.info('Anomaly prediction completed', {
    output_file: result.outputPath,
    processed_events: result.processedEvents,
    anomalies_count: result.anomaliesCount,
    model_threshold: result.modelThreshold,
  });
}

function registerShutdown({ onShutdown }) {
  let shuttingDown = false;

  const shutdown = async (signal) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logger.info('Shutting down', { signal });
    await onShutdown();
    process.exit(0);
  };

  process.on('SIGINT', () => {
    shutdown('SIGINT').catch((error) => {
      logger.error('Shutdown error', { error: error.message });
      process.exit(1);
    });
  });

  process.on('SIGTERM', () => {
    shutdown('SIGTERM').catch((error) => {
      logger.error('Shutdown error', { error: error.message });
      process.exit(1);
    });
  });
}

async function main() {
  const command = process.argv[2] || 'start';
  const commandArg = process.argv[3];

  const config = loadConfig();
  const db = new ThreatDatabase(config.dbPath);
  const pipeline = new ThreatPipeline({ db, config });

  let watcher = null;
  let apiServer = null;

  const cleanup = async () => {
    if (watcher) {
      watcher.stop();
      watcher = null;
    }
    if (apiServer) {
      try {
        await apiServer.stop();
      } catch {
        // ignore cleanup failures
      }
      apiServer = null;
    }
    db.close();
  };

  try {
    if (command === 'init') {
      logger.info('Database initialized', { dbPath: config.dbPath });
      await cleanup();
      return;
    }

    if (command === 'process') {
      await runProcessCommand(pipeline, commandArg);
      await cleanup();
      return;
    }

    if (command === 'train') {
      const trainer = new LlmFewShotTrainer({
        db,
        modelPath: config.llmTrainedModelPath,
        maxExamplesPerThreat: config.llmTrainMaxExamplesPerThreat,
      });

      await runTrainCommand({
        trainer,
        targetFile: commandArg,
        sourceLimit: config.llmTrainSourceLimit,
      });

      await cleanup();
      return;
    }

    if (command === 'train-anomaly') {
      const trainer = new AnomalyModelTrainer({
        db,
        modelPath: config.anomalyModelPath,
        piiSalt: config.piiSalt,
        thresholdQuantile: config.anomalyTrainQuantile,
        predictOutputDir: config.outputDir,
      });

      await runAnomalyTrainCommand({
        trainer,
        targetFile: commandArg,
        config,
      });

      await cleanup();
      return;
    }

    if (command === 'predict-anomaly') {
      const trainer = new AnomalyModelTrainer({
        db,
        modelPath: config.anomalyModelPath,
        piiSalt: config.piiSalt,
        thresholdQuantile: config.anomalyTrainQuantile,
        predictOutputDir: config.outputDir,
      });

      await runAnomalyPredictCommand({
        trainer,
        targetFile: commandArg,
        config,
      });

      await cleanup();
      return;
    }

    if (command === 'serve') {
      apiServer = createApiServer({ db, port: config.apiPort });
      await apiServer.start();
      logger.info('API server started', { port: config.apiPort });

      registerShutdown({ onShutdown: cleanup });
      await new Promise(() => {});
      return;
    }

    if (command === 'watch') {
      watcher = new DirectoryWatcher({
        inputDir: config.inputDir,
        scanIntervalMs: config.scanIntervalMs,
        processExistingOnStart: config.processExistingOnStart,
        onFile: async (filePath) => {
          await pipeline.processFile(filePath);
        },
      });
      await watcher.start();
      logger.info('Watcher started', { inputDir: config.inputDir });

      registerShutdown({ onShutdown: cleanup });
      await new Promise(() => {});
      return;
    }

    if (command === 'start') {
      watcher = new DirectoryWatcher({
        inputDir: config.inputDir,
        scanIntervalMs: config.scanIntervalMs,
        processExistingOnStart: config.processExistingOnStart,
        onFile: async (filePath) => {
          await pipeline.processFile(filePath);
        },
      });

      apiServer = createApiServer({ db, port: config.apiPort });

      await watcher.start();
      await apiServer.start();

      logger.info('Application started', {
        inputDir: config.inputDir,
        apiPort: config.apiPort,
        dbPath: config.dbPath,
      });

      registerShutdown({ onShutdown: cleanup });
      await new Promise(() => {});
      return;
    }

    throw new Error(`Unknown command: ${command}`);
  } catch (error) {
    logger.error('Application failed', { error: error.message });
    await cleanup();
    process.exit(1);
  }
}

main();
