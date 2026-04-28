const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { ThreatDatabase } = require('../src/core/database');
const { ThreatPipeline } = require('../src/core/pipeline');

test('pipeline processes CSV and writes detections', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-pipeline-'));
  const csvPath = path.join(tempDir, 'input.csv');
  const dbPath = path.join(tempDir, 'threats.db');

  const csv = [
    'timestamp,client_ip,method,url,status,user_agent,response_bytes',
    '2026-03-05T10:00:00Z,10.0.0.1,GET,/index.html,200,Mozilla,1200',
    '2026-03-05T10:00:01Z,10.0.0.2,GET,/search?q=<script>alert(1)</script>,200,curl,500',
    '2026-03-05T10:00:02Z,10.0.0.3,GET,/download?file=../../etc/passwd,200,wget,650',
    '2026-03-05T10:00:03Z,10.0.0.4,GET,/login?user=admin\' OR 1=1 --,401,curl,450',
  ].join('\n');

  fs.writeFileSync(csvPath, csv, 'utf8');

  const db = new ThreatDatabase(dbPath);
  const pipeline = new ThreatPipeline({
    db,
    config: {
      piiSalt: 'test-salt',
      anomalyThreshold: 0.65,
      batchSize: 100,
      llmEndpoint: '',
      llmModel: 'Foundation-Sec-8B',
      llmTimeoutMs: 1000,
    },
  });

  const result = await pipeline.processFile(csvPath);
  assert.equal(result.status, 'COMPLETED');
  assert.equal(result.processed, 4);
  assert.ok(result.detections >= 2);

  const stats = db.getStats();
  assert.equal(Number(stats.total_events), 4);
  assert.ok(Number(stats.total_detections) >= 2);

  const detections = db.getDetections({ limit: 20 });
  assert.ok(detections.some((row) => row.threat_type === 'Cross-Site Scripting'));
  assert.ok(detections.some((row) => row.threat_type === 'Path Traversal'));

  db.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});