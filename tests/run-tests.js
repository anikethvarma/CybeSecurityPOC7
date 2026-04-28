const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { parseCsvLine } = require('../src/utils/csv');
const { decodeRawLogLine } = require('../src/utils/logDecoder');
const { matchOwaspRules } = require('../src/core/owaspRules');
const {
  JSON_EXPORT_COLUMNS,
  formatDetectionRecord,
  formatDetectionJsonExport,
} = require('../src/core/detectionOutput');
const { ThreatDatabase } = require('../src/core/database');
const { ThreatPipeline } = require('../src/core/pipeline');
const { LlmFewShotTrainer } = require('../src/core/llmTrainer');
const { AnomalyModelTrainer } = require('../src/core/anomalyTrainer');

function run(name, fn) {
  try {
    const result = fn();
    if (result && typeof result.then === 'function') {
      return result
        .then(() => {
          process.stdout.write(`PASS ${name}\n`);
        })
        .catch((error) => {
          process.stdout.write(`FAIL ${name}: ${error.message}\n`);
          throw error;
        });
    }
    process.stdout.write(`PASS ${name}\n`);
    return Promise.resolve();
  } catch (error) {
    process.stdout.write(`FAIL ${name}: ${error.message}\n`);
    return Promise.reject(error);
  }
}

function buildPipelineConfig(db, overrides = {}) {
  return new ThreatPipeline({
    db,
    config: {
      piiSalt: 'test-salt',
      anomalyThreshold: 0.65,
      batchSize: 100,
      llmEndpoint: '',
      llmModel: 'Foundation-Sec-8B',
      llmTimeoutMs: 1000,
      jsonExportEnabled: false,
      outputDir: path.join(os.tmpdir(), 'threat-pipeline-export-ignore'),
      ...overrides,
    },
  });
}

async function runCsvTest() {
  const line = '2026-03-05T10:00:00Z,"10.0.0.1","GET","/path?q=one,two",200,"Agent ""X""",123';
  const parsed = parseCsvLine(line);

  assert.equal(parsed[0], '2026-03-05T10:00:00Z');
  assert.equal(parsed[1], '10.0.0.1');
  assert.equal(parsed[3], '/path?q=one,two');
  assert.equal(parsed[5], 'Agent "X"');
  assert.equal(parsed[6], '123');
}

async function runRawDecoderTest() {
  const rawLine = '<150>Jan 28 08:59:59 servernameabc httpd[12345]: 0.0.0.0 0.1.0.1 12345 abc.example.net - - [28/Jan/2026:08:59:59 +0530] "GET /etc.clientlibs/UtxPortal/clientlibs/clientlib-angular18.4.0/resources/manifest.json HTTP/1.1" 302 - 1 "https://abc.example.com//UtxPortal/us/en/home/megamenu.html" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"';

  const decoded = decodeRawLogLine(rawLine);

  assert.equal(decoded.program, 'httpd');
  assert.equal(decoded.client_ip, '0.0.0.0');
  assert.equal(decoded.method, 'GET');
  assert.equal(
    decoded.url,
    '/etc.clientlibs/UtxPortal/clientlibs/clientlib-angular18.4.0/resources/manifest.json',
  );
  assert.equal(decoded.status, '302');
  assert.ok(decoded.user_agent.includes('Mozilla/5.0'));
}

async function runRuleTests() {
  const sqliMatches = matchOwaspRules({
    url: '/login?user=admin\' OR 1=1 --',
    request: 'GET /login?user=admin\' OR 1=1 -- HTTP/1.1',
    query: 'user=admin\' OR 1=1 --',
    userAgent: 'curl/8.2',
  });
  assert.ok(sqliMatches.length > 0);
  assert.equal(sqliMatches[0].threatType, 'SQL Injection');

  const traversalMatches = matchOwaspRules({
    url: '/download?file=../../etc/passwd',
    request: 'GET /download?file=../../etc/passwd HTTP/1.1',
    query: 'file=../../etc/passwd',
    userAgent: 'curl/8.2',
  });
  assert.ok(traversalMatches.some((item) => item.threatType === 'Path Traversal'));
}

async function runThreatCoverageTest() {
  const samples = [
    ['Cross-Site Scripting (XSS)', 'GET /search?q=<script>alert</script> HTTP/1.1'],
    ['Sensitive Information Disclosure', 'GET /download?api_key=ABCDEF123456 HTTP/1.1'],
    ['Broken Authentication', 'GET /login?admin=true&auth=0 HTTP/1.1'],
    ['Server-Side Template Injection (SSTI)', 'GET /?name={{test}} HTTP/1.1'],
    ['Path Traversal', 'GET /?file=../../secret HTTP/1.1'],
    ['OS Command Injection', 'GET /?cmd=`test` HTTP/1.1'],
    ['CSRF', 'POST /transfer?csrf_token=none HTTP/1.1'],
    ['Rate Limiting Bypass', 'GET /api?x-real-ip=1.2.3.4&throttle=off HTTP/1.1'],
    ['IDOR', 'GET /api/account/12345 HTTP/1.1'],
    ['Clickjacking', 'GET /?x-frame-options=allowall HTTP/1.1'],
    ['Insecure Input Validation', 'GET /?input=%3cimg%3e HTTP/1.1'],
    ['Open Redirect', 'GET /redirect?redirect=//evil.example HTTP/1.1'],
    ['Cache Deception', 'GET /account/profile.css?x=1 HTTP/1.1'],
    ['Cache Poisoning', 'GET /?x-host=evil.example HTTP/1.1'],
    ['Local File Inclusion (LFI)', 'GET /?page=win.ini HTTP/1.1'],
    ['Server Side Request Forgery (SSRF)', 'GET /fetch?url=http://metadata.google.internal HTTP/1.1'],
    ['Hardcoded Credential Exposure', 'POST /api password=HardCoded123 HTTP/1.1'],
    ['Remote Code Execution (RCE)', 'GET /?fn=exec(test) HTTP/1.1'],
    ['Authentication Failures', 'GET /login HTTP/1.1 401 auth failed'],
    ['Recon / Scanner Indicators', 'GET /robots.txt HTTP/1.1 User-Agent: masscan'],
    ['SQL Injection', 'GET /?id=1 UNION SELECT value FROM table HTTP/1.1'],
    ['Blind SQL Injection', 'GET /?id=1 AND SLEEP(3) HTTP/1.1'],
  ];

  for (const [threat, payload] of samples) {
    const matches = matchOwaspRules({
      url: payload,
      request: payload,
      query: payload,
      userAgent: payload,
    });

    assert.ok(
      matches.some((entry) => entry.threatType === threat),
      `Expected threat not matched: ${threat}`,
    );
  }
}

async function runOutputShapeTest() {
  const row = {
    id: 101,
    created_at: '2026-03-05T11:50:00.000Z',
    threat_type: 'Cross-Site Scripting (XSS)',
    severity: 'Medium',
    confidence: 0.85,
    summary: 'Rule matched: XSS_SCRIPT',
    evidence_json: JSON.stringify({
      rules: [
        {
          ruleId: 'XSS_SCRIPT',
          evidence: '<script>alert(1)</script>',
        },
      ],
    }),
    method: 'GET',
    url: '/feedback?q=<script>alert(1)</script>',
    line_number: 501,
    ip_hash: 'abcd1234',
    raw_payload: JSON.stringify({
      source_ip: '0.0.0.0',
      forwarded_ip: '0.1.0.1',
      host: 'abc.example.net',
      auth_user: '-',
      request: 'GET /feedback?q=<script>alert(1)</script> HTTP/1.1',
    }),
  };

  const output = formatDetectionRecord(row, { chunkSize: 100 });
  assert.equal(output.threat_id, 101);
  assert.equal(output.title, 'Cross-Site Scripting (XSS) Attempt');
  assert.equal(output.threat_type, 'XSS');
  assert.equal(output.severity, 'Medium');
  assert.equal(output.confidence, 85);
  assert.equal(output.source_ip, '0.0.0.0');
  assert.equal(output.target_ip, '0.1.0.1');
  assert.equal(output.hostname, 'abc.example.net');
  assert.equal(output.username, null);
  assert.equal(output.event_type, 'security');
  assert.equal(output.chunk, 6);
  assert.equal(output.created_at, '2026-03-05T11:50:00.000Z');

  const jsonExport = formatDetectionJsonExport([row], { chunkSize: 100 })[0];
  assert.deepEqual(Object.keys(jsonExport), JSON_EXPORT_COLUMNS);
}

async function runLlmTrainingFromFileTest() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-pipeline-train-file-'));
  const csvPath = path.join(tempDir, 'labeled.csv');
  const modelPath = path.join(tempDir, 'llm_fewshot_model.json');

  const csv = [
    'threat_type,severity,request,summary',
    '"Cross-Site Scripting (XSS)",High,"GET /search?q=<script>alert(1)</script> HTTP/1.1","XSS payload in query"',
    '"Path Traversal",High,"GET /download?file=../../etc/passwd HTTP/1.1","Traversal payload in file parameter"',
  ].join('\n');

  fs.writeFileSync(csvPath, csv, 'utf8');

  try {
    const trainer = new LlmFewShotTrainer({
      db: null,
      modelPath,
      maxExamplesPerThreat: 10,
    });

    const result = await trainer.trainFromFile(csvPath);
    assert.ok(fs.existsSync(result.filePath));
    assert.ok(result.totalExamples >= 2);

    const payload = JSON.parse(fs.readFileSync(result.filePath, 'utf8'));
    assert.equal(payload.model_type, 'llm_fewshot');
    assert.ok(Array.isArray(payload.examples));
    assert.ok(payload.examples.some((entry) => entry.threat_type === 'Cross-Site Scripting (XSS)'));
    assert.ok(payload.examples.some((entry) => entry.threat_type === 'Path Traversal'));
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function runLlmTrainingFromDbTest() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-pipeline-train-db-'));
  const csvPath = path.join(tempDir, 'input.csv');
  const dbPath = path.join(tempDir, 'threats.db');
  const modelPath = path.join(tempDir, 'llm_fewshot_model.json');

  const csv = [
    'timestamp,client_ip,method,url,status,user_agent,response_bytes',
    '2026-03-05T10:00:01Z,10.0.0.2,GET,/search?q=<script>alert(1)</script>,200,curl,500',
    '2026-03-05T10:00:02Z,10.0.0.3,GET,/download?file=../../etc/passwd,200,wget,650',
    '2026-03-05T10:00:03Z,10.0.0.4,GET,/login?user=admin\' OR 1=1 --,401,curl,450',
  ].join('\n');

  fs.writeFileSync(csvPath, csv, 'utf8');

  const db = new ThreatDatabase(dbPath);
  try {
    const pipeline = buildPipelineConfig(db);
    await pipeline.processFile(csvPath);

    const trainer = new LlmFewShotTrainer({
      db,
      modelPath,
      maxExamplesPerThreat: 10,
    });

    const result = await trainer.trainFromDatabase({ limit: 100 });
    assert.ok(fs.existsSync(result.filePath));
    assert.ok(result.totalExamples >= 2);

    const payload = JSON.parse(fs.readFileSync(result.filePath, 'utf8'));
    assert.ok(Array.isArray(payload.threat_distribution));
    assert.ok(payload.threat_distribution.length >= 1);
  } finally {
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function runAnomalyTrainPredictTest() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-pipeline-anomaly-train-'));
  const normalPath = path.join(tempDir, 'normal.csv');
  const scoringPath = path.join(tempDir, 'scoring.csv');
  const modelPath = path.join(tempDir, 'anomaly_model.json');

  const header = 'timestamp,client_ip,method,url,status,user_agent,response_bytes';
  const normalRows = [header];
  for (let i = 0; i < 60; i += 1) {
    normalRows.push(
      `2026-03-05T10:${String(i % 60).padStart(2, '0')}:00Z,10.0.0.${(i % 5) + 1},GET,/home/page${i % 3}.html,200,Mozilla/5.0,1200`,
    );
  }

  const scoringRows = [
    header,
    ...normalRows.slice(1, 16),
    '2026-03-05T11:59:59Z,10.0.0.99,TRACE,/admin/export?file=../../etc/passwd&cmd=%24%28cat%20/etc/passwd%29&x=1&y=2&z=3,500,sqlmap/1.7,1',
  ];

  fs.writeFileSync(normalPath, normalRows.join('\n'), 'utf8');
  fs.writeFileSync(scoringPath, scoringRows.join('\n'), 'utf8');

  try {
    const trainer = new AnomalyModelTrainer({
      db: null,
      modelPath,
      piiSalt: 'test-salt',
      thresholdQuantile: 0.95,
      predictOutputDir: tempDir,
    });

    const trainResult = await trainer.trainFromFile(normalPath);
    assert.ok(fs.existsSync(trainResult.filePath));
    assert.ok(trainResult.trainingSamples >= 50);
    assert.ok(trainResult.threshold > 0);

    const predictResult = await trainer.predictFile(scoringPath, {
      outputDir: tempDir,
      maxItems: 50,
    });
    assert.ok(fs.existsSync(predictResult.outputPath));
    assert.equal(predictResult.processedEvents, scoringRows.length - 1);

    const payload = JSON.parse(fs.readFileSync(predictResult.outputPath, 'utf8'));
    assert.ok(Array.isArray(payload.top_candidates));
    assert.ok(payload.top_candidates.length > 0);
    assert.ok(payload.top_candidates.some((entry) => entry.method === 'TRACE'));

    const traceCandidate = payload.top_candidates.find((entry) => entry.method === 'TRACE');
    assert.ok(traceCandidate.score >= 0.5);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function runPipelineCsvTest() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-pipeline-csv-'));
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
  try {
    const pipeline = buildPipelineConfig(db);
    const result = await pipeline.processFile(csvPath);
    assert.equal(result.status, 'COMPLETED');
    assert.equal(result.processed, 4);
    assert.ok(result.detections >= 2);

    const stats = db.getStats();
    assert.equal(Number(stats.total_events), 4);
    assert.ok(Number(stats.total_detections) >= 2);
  } finally {
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function runPipelineCsvRawColumnTest() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-pipeline-csv-rawcol-'));
  const csvPath = path.join(tempDir, 'input.csv');
  const dbPath = path.join(tempDir, 'threats.db');

  const csv = [
    'logevent',
    '"<150>Jan 28 09:00:01 servernameabc httpd[12345]: 10.0.0.9 0.1.0.1 12345 abc.example.net - - [28/Jan/2026:09:00:01 +0530] ""GET /download?file=../../etc/passwd HTTP/1.1"" 404 - 1 ""-"" ""curl/8.2"""',
  ].join('\n');

  fs.writeFileSync(csvPath, csv, 'utf8');

  const db = new ThreatDatabase(dbPath);
  try {
    const pipeline = buildPipelineConfig(db);
    const result = await pipeline.processFile(csvPath);

    assert.equal(result.status, 'COMPLETED');
    assert.ok(result.processed >= 1);
    assert.ok(result.detections >= 1);
  } finally {
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function runPipelineRawLogTest() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-pipeline-raw-'));
  const logPath = path.join(tempDir, 'input.log');
  const dbPath = path.join(tempDir, 'threats.db');

  const lines = [
    '<150>Jan 28 08:59:59 servernameabc httpd[12345]: 0.0.0.0 0.1.0.1 12345 abc.example.net - - [28/Jan/2026:08:59:59 +0530] "GET /etc.clientlibs/UtxPortal/clientlibs/clientlib-angular18.4.0/resources/manifest.json HTTP/1.1" 302 - 1 "https://abc.example.com//UtxPortal/us/en/home/megamenu.html" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"',
    '<150>Jan 28 09:00:01 servernameabc httpd[12345]: 10.0.0.9 0.1.0.1 12345 abc.example.net - - [28/Jan/2026:09:00:01 +0530] "GET /download?file=../../etc/passwd HTTP/1.1" 404 - 1 "-" "curl/8.2"',
  ].join('\n');

  fs.writeFileSync(logPath, lines, 'utf8');

  const db = new ThreatDatabase(dbPath);
  try {
    const pipeline = buildPipelineConfig(db);
    const result = await pipeline.processFile(logPath);

    assert.equal(result.status, 'COMPLETED');
    assert.equal(result.processed, 2);
    assert.ok(result.detections >= 1);
  } finally {
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function runJsonExportFileTest() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-pipeline-export-'));
  const csvPath = path.join(tempDir, 'input.csv');
  const dbPath = path.join(tempDir, 'threats.db');
  const outputDir = path.join(tempDir, 'output');

  const csv = [
    'timestamp,client_ip,method,url,status,user_agent,response_bytes',
    '2026-03-05T10:00:02Z,10.0.0.3,GET,/download?file=../../etc/passwd,200,wget,650',
  ].join('\n');

  fs.writeFileSync(csvPath, csv, 'utf8');

  const db = new ThreatDatabase(dbPath);
  try {
    const pipeline = buildPipelineConfig(db, {
      jsonExportEnabled: true,
      outputDir,
    });

    const result = await pipeline.processFile(csvPath);
    assert.equal(result.status, 'COMPLETED');
    assert.ok(result.export_file);
    assert.ok(fs.existsSync(result.export_file));

    const payload = JSON.parse(fs.readFileSync(result.export_file, 'utf8'));
    assert.ok(Array.isArray(payload));
    assert.ok(payload.length >= 1);
    assert.deepEqual(Object.keys(payload[0]), JSON_EXPORT_COLUMNS);
  } finally {
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

(async () => {
  try {
    await run('CSV parser', runCsvTest);
    await run('Raw log decoder', runRawDecoderTest);
    await run('OWASP rules', runRuleTests);
    await run('Threat coverage (requested 22 types)', runThreatCoverageTest);
    await run('Detection output schema', runOutputShapeTest);
    await run('LLM training from labeled file', runLlmTrainingFromFileTest);
    await run('LLM training from DB detections', runLlmTrainingFromDbTest);
    await run('Anomaly train + predict workflow', runAnomalyTrainPredictTest);
    await run('Pipeline E2E (CSV)', runPipelineCsvTest);
    await run('Pipeline E2E (CSV raw log column)', runPipelineCsvRawColumnTest);
    await run('Pipeline E2E (raw logs)', runPipelineRawLogTest);
    await run('JSON export file', runJsonExportFileTest);
    process.stdout.write('ALL TESTS PASSED\n');
  } catch {
    process.exit(1);
  }
})();
