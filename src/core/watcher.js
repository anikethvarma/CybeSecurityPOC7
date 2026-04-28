const fs = require('node:fs');
const path = require('node:path');
const logger = require('../utils/logger');

const SUPPORTED_EXTENSIONS = new Set(['.csv', '.log', '.txt']);

function isSupportedInputFile(fileName) {
  const ext = path.extname(fileName || '').toLowerCase();
  return SUPPORTED_EXTENSIONS.has(ext);
}

class DirectoryWatcher {
  constructor({ inputDir, scanIntervalMs, processExistingOnStart, onFile }) {
    this.inputDir = path.resolve(inputDir);
    this.scanIntervalMs = scanIntervalMs;
    this.processExistingOnStart = processExistingOnStart;
    this.onFile = onFile;
    this.timer = null;
    this.seen = new Map();
    this.inFlight = false;
  }

  async bootstrapSeenFiles() {
    fs.mkdirSync(this.inputDir, { recursive: true });

    const entries = fs.readdirSync(this.inputDir, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isFile() || !isSupportedInputFile(entry.name)) {
        continue;
      }

      const fullPath = path.join(this.inputDir, entry.name);
      const stat = fs.statSync(fullPath);
      this.seen.set(fullPath, stat.mtimeMs);

      if (this.processExistingOnStart) {
        await this.onFile(fullPath);
      }
    }
  }

  async scan() {
    if (this.inFlight) {
      return;
    }
    this.inFlight = true;

    try {
      const entries = fs.readdirSync(this.inputDir, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isFile() || !isSupportedInputFile(entry.name)) {
          continue;
        }

        const fullPath = path.join(this.inputDir, entry.name);
        const stat = fs.statSync(fullPath);
        const previousMtime = this.seen.get(fullPath);

        if (!previousMtime) {
          this.seen.set(fullPath, stat.mtimeMs);
          logger.info('New input file detected', { file: fullPath });
          await this.onFile(fullPath);
          continue;
        }

        if (stat.mtimeMs > previousMtime) {
          this.seen.set(fullPath, stat.mtimeMs);
          logger.info('Updated input file detected', { file: fullPath });
          await this.onFile(fullPath);
        }
      }
    } catch (error) {
      logger.error('Watcher scan failed', { error: error.message });
    } finally {
      this.inFlight = false;
    }
  }

  async start() {
    logger.info('Initializing watcher', {
      inputDir: this.inputDir,
      scanIntervalMs: this.scanIntervalMs,
      processExistingOnStart: this.processExistingOnStart,
      supportedExtensions: Array.from(SUPPORTED_EXTENSIONS).join(','),
    });

    await this.bootstrapSeenFiles();
    this.timer = setInterval(() => {
      this.scan().catch((error) => {
        logger.error('Watcher scan error', { error: error.message });
      });
    }, this.scanIntervalMs);
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}

module.exports = {
  DirectoryWatcher,
};