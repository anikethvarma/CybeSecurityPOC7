const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

class ThreatDatabase {
  constructor(dbPath) {
    const dir = path.dirname(dbPath);
    fs.mkdirSync(dir, { recursive: true });

    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.initialize();
  }

  initialize() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS pipeline_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_file TEXT NOT NULL,
        started_at TEXT NOT NULL,
        ended_at TEXT,
        status TEXT NOT NULL,
        processed_records INTEGER DEFAULT 0,
        detections_count INTEGER DEFAULT 0,
        error_message TEXT
      );

      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id INTEGER NOT NULL,
        source_file TEXT NOT NULL,
        line_number INTEGER,
        timestamp TEXT,
        ip_hash TEXT,
        method TEXT,
        url TEXT,
        query TEXT,
        status INTEGER,
        user_agent TEXT,
        response_bytes INTEGER,
        anomaly_score REAL DEFAULT 0,
        suspicious INTEGER DEFAULT 0,
        raw_payload TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(run_id) REFERENCES pipeline_runs(id)
      );

      CREATE TABLE IF NOT EXISTS detections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id INTEGER NOT NULL,
        event_id INTEGER NOT NULL,
        threat_type TEXT NOT NULL,
        owasp_category TEXT,
        mitre_technique TEXT,
        severity TEXT NOT NULL,
        confidence REAL,
        source TEXT,
        summary TEXT,
        evidence_json TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(run_id) REFERENCES pipeline_runs(id),
        FOREIGN KEY(event_id) REFERENCES events(id)
      );

      CREATE TABLE IF NOT EXISTS processed_files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_path TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        file_mtime INTEGER NOT NULL,
        processed_at TEXT NOT NULL,
        run_id INTEGER,
        UNIQUE(file_path, file_size, file_mtime)
      );

      CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id);
      CREATE INDEX IF NOT EXISTS idx_events_suspicious ON events(suspicious);
      CREATE INDEX IF NOT EXISTS idx_detections_run ON detections(run_id);
      CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
      CREATE INDEX IF NOT EXISTS idx_detections_created_at ON detections(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_processed_files_path ON processed_files(file_path);
    `);
  }

  beginRun(sourceFile) {
    const startedAt = new Date().toISOString();
    const stmt = this.db.prepare(`
      INSERT INTO pipeline_runs (source_file, started_at, status)
      VALUES (?, ?, 'RUNNING')
    `);
    const result = stmt.run(sourceFile, startedAt);
    return Number(result.lastInsertRowid);
  }

  completeRun(runId, status, processedRecords, detectionsCount, errorMessage = null) {
    const stmt = this.db.prepare(`
      UPDATE pipeline_runs
      SET ended_at = ?,
          status = ?,
          processed_records = ?,
          detections_count = ?,
          error_message = ?
      WHERE id = ?
    `);
    stmt.run(new Date().toISOString(), status, processedRecords, detectionsCount, errorMessage, runId);
  }

  insertEvent(event) {
    const stmt = this.db.prepare(`
      INSERT INTO events (
        run_id,
        source_file,
        line_number,
        timestamp,
        ip_hash,
        method,
        url,
        query,
        status,
        user_agent,
        response_bytes,
        anomaly_score,
        suspicious,
        raw_payload,
        created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const result = stmt.run(
      event.runId,
      event.sourceFile,
      event.lineNumber,
      event.timestamp,
      event.ipHash,
      event.method,
      event.url,
      event.query,
      event.status,
      event.userAgent,
      event.responseBytes,
      event.anomalyScore,
      event.suspicious,
      event.rawPayload,
      new Date().toISOString(),
    );

    return Number(result.lastInsertRowid);
  }

  insertDetection(detection) {
    const stmt = this.db.prepare(`
      INSERT INTO detections (
        run_id,
        event_id,
        threat_type,
        owasp_category,
        mitre_technique,
        severity,
        confidence,
        source,
        summary,
        evidence_json,
        created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const result = stmt.run(
      detection.runId,
      detection.eventId,
      detection.threatType,
      detection.owaspCategory,
      detection.mitreTechnique,
      detection.severity,
      detection.confidence,
      detection.source,
      detection.summary,
      JSON.stringify(detection.evidence || {}),
      new Date().toISOString(),
    );

    return Number(result.lastInsertRowid);
  }

  getDetections({ limit = 100, severity = null } = {}) {
    if (severity) {
      const stmt = this.db.prepare(`
        SELECT d.id,
               d.run_id,
               d.created_at,
               d.threat_type,
               d.owasp_category,
               d.mitre_technique,
               d.severity,
               d.confidence,
               d.source,
               d.summary,
               d.evidence_json,
               e.timestamp,
               e.line_number,
               e.url,
               e.method,
               e.query,
               e.status,
               e.user_agent,
               e.ip_hash,
               e.raw_payload,
               e.source_file
        FROM detections d
        JOIN events e ON e.id = d.event_id
        WHERE d.severity = ?
        ORDER BY d.created_at DESC
        LIMIT ?
      `);
      return stmt.all(severity, limit);
    }

    const stmt = this.db.prepare(`
      SELECT d.id,
             d.run_id,
             d.created_at,
             d.threat_type,
             d.owasp_category,
             d.mitre_technique,
             d.severity,
             d.confidence,
             d.source,
             d.summary,
             d.evidence_json,
             e.timestamp,
             e.line_number,
             e.url,
             e.method,
             e.query,
             e.status,
             e.user_agent,
             e.ip_hash,
             e.raw_payload,
             e.source_file
      FROM detections d
      JOIN events e ON e.id = d.event_id
      ORDER BY d.created_at DESC
      LIMIT ?
    `);

    return stmt.all(limit);
  }

  getDetectionsByRun(runId) {
    const stmt = this.db.prepare(`
      SELECT d.id,
             d.run_id,
             d.created_at,
             d.threat_type,
             d.owasp_category,
             d.mitre_technique,
             d.severity,
             d.confidence,
             d.source,
             d.summary,
             d.evidence_json,
             e.timestamp,
             e.line_number,
             e.url,
             e.method,
             e.query,
             e.status,
             e.user_agent,
             e.ip_hash,
             e.raw_payload,
             e.source_file
      FROM detections d
      JOIN events e ON e.id = d.event_id
      WHERE d.run_id = ?
      ORDER BY d.id ASC
    `);

    return stmt.all(runId);
  }

  getEvents({ limit = 10_000, suspicious = null } = {}) {
    const safeLimit = Number.isFinite(limit) ? limit : 10_000;

    if (suspicious === null || suspicious === undefined) {
      const stmt = this.db.prepare(`
        SELECT id,
               run_id,
               source_file,
               line_number,
               timestamp,
               ip_hash,
               method,
               url,
               query,
               status,
               user_agent,
               response_bytes,
               anomaly_score,
               suspicious,
               raw_payload,
               created_at
        FROM events
        ORDER BY id DESC
        LIMIT ?
      `);
      return stmt.all(safeLimit);
    }

    const stmt = this.db.prepare(`
      SELECT id,
             run_id,
             source_file,
             line_number,
             timestamp,
             ip_hash,
             method,
             url,
             query,
             status,
             user_agent,
             response_bytes,
             anomaly_score,
             suspicious,
             raw_payload,
             created_at
      FROM events
      WHERE suspicious = ?
      ORDER BY id DESC
      LIMIT ?
    `);
    return stmt.all(Number(suspicious) ? 1 : 0, safeLimit);
  }

  getStats() {
    const totals = this.db
      .prepare(`
      SELECT
        (SELECT COUNT(*) FROM events) AS total_events,
        (SELECT COUNT(*) FROM detections) AS total_detections,
        (SELECT COUNT(*) FROM pipeline_runs WHERE status = 'COMPLETED') AS completed_runs,
        (SELECT COUNT(*) FROM pipeline_runs WHERE status = 'FAILED') AS failed_runs
    `)
      .get();

    const bySeverity = this.db
      .prepare(`
      SELECT severity, COUNT(*) AS count
      FROM detections
      GROUP BY severity
      ORDER BY count DESC
    `)
      .all();

    return {
      ...totals,
      bySeverity,
    };
  }

  getRecentRuns(limit = 20) {
    const stmt = this.db.prepare(`
      SELECT id, source_file, started_at, ended_at, status, processed_records, detections_count, error_message
      FROM pipeline_runs
      ORDER BY id DESC
      LIMIT ?
    `);
    return stmt.all(limit);
  }

  isFileProcessed(filePath, fileSize, fileMtime) {
    const stmt = this.db.prepare(`
      SELECT id
      FROM processed_files
      WHERE file_path = ? AND file_size = ? AND file_mtime = ?
      LIMIT 1
    `);
    const row = stmt.get(filePath, fileSize, fileMtime);
    return Boolean(row);
  }

  recordProcessedFile(filePath, fileSize, fileMtime, runId = null) {
    const stmt = this.db.prepare(`
      INSERT OR IGNORE INTO processed_files (file_path, file_size, file_mtime, processed_at, run_id)
      VALUES (?, ?, ?, ?, ?)
    `);
    stmt.run(filePath, fileSize, fileMtime, new Date().toISOString(), runId);
  }

  close() {
    this.db.close();
  }
}

module.exports = {
  ThreatDatabase,
};
