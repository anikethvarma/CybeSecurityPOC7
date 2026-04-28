const fs = require('node:fs');
const path = require('node:path');
const { formatDetectionJsonExport } = require('./detectionOutput');

function sanitizeFileSegment(input) {
  return String(input || 'run')
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 80) || 'run';
}

function buildExportName(runId, sourceFile) {
  const base = sanitizeFileSegment(path.basename(sourceFile, path.extname(sourceFile)));
  return `run-${runId}-${base}-detections.json`;
}

function exportDetectionsJson({ outputDir, runId, sourceFile, rows, chunkSize = 100 }) {
  fs.mkdirSync(outputDir, { recursive: true });

  const detections = formatDetectionJsonExport(rows, { chunkSize });
  const fileName = buildExportName(runId, sourceFile);
  const filePath = path.join(outputDir, fileName);

  fs.writeFileSync(filePath, JSON.stringify(detections, null, 2), 'utf8');
  return {
    filePath,
    count: detections.length,
  };
}

module.exports = {
  exportDetectionsJson,
};