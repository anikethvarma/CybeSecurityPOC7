const fs = require('node:fs');
const readline = require('node:readline');
const { decodeRawLogLine, looksLikeRawLogLine } = require('./logDecoder');

const CSV_HEADER_HINTS = new Set([
  'timestamp',
  '@timestamp',
  'date',
  'time',
  'client_ip',
  'ip',
  'remote_addr',
  'source_ip',
  'src_ip',
  'method',
  'http_method',
  'url',
  'path',
  'request',
  'status',
  'status_code',
  'http_status',
  'user_agent',
  'response_bytes',
]);

function parseCsvLine(line) {
  const out = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];

    if (char === '"') {
      const next = line[i + 1];
      if (inQuotes && next === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }

    if (char === ',' && !inQuotes) {
      out.push(current);
      current = '';
      continue;
    }

    current += char;
  }

  out.push(current);
  return out.map((value) => value.trim());
}

function normalizeHeaders(headers) {
  return headers.map((header) => header.trim());
}

function looksLikeCsvHeader(line) {
  if (!line || !line.includes(',')) {
    return false;
  }

  if (looksLikeRawLogLine(line)) {
    return false;
  }

  const headers = normalizeHeaders(parseCsvLine(line)).map((value) => value.toLowerCase());
  const hintMatches = headers.filter((header) => CSV_HEADER_HINTS.has(header)).length;

  if (hintMatches >= 2) {
    return true;
  }

  return hintMatches >= 1 && headers.length >= 3;
}

async function detectInputFormat(filePath) {
  const stream = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

  try {
    for await (const line of rl) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }

      if (looksLikeCsvHeader(trimmed)) {
        return 'csv';
      }

      if (looksLikeRawLogLine(trimmed)) {
        return 'raw';
      }

      return trimmed.includes(',') ? 'csv' : 'raw';
    }

    return 'raw';
  } finally {
    rl.close();
    stream.close();
  }
}

async function* readCsvRecords(filePath) {
  const stream = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

  let headers = null;
  let lineNo = 0;

  try {
    for await (const line of rl) {
      lineNo += 1;
      if (!line || line.trim().length === 0) {
        continue;
      }

      if (!headers) {
        headers = normalizeHeaders(parseCsvLine(line));
        continue;
      }

      const values = parseCsvLine(line);
      const record = {};
      for (let i = 0; i < headers.length; i += 1) {
        record[headers[i]] = values[i] ?? '';
      }
      record.__line = lineNo;
      yield record;
    }
  } finally {
    rl.close();
    stream.close();
  }
}

async function* readRawLogRecords(filePath) {
  const stream = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

  let lineNo = 0;

  try {
    for await (const line of rl) {
      lineNo += 1;
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }

      const decoded = decodeRawLogLine(trimmed) || { message: trimmed, raw_line: trimmed };
      decoded.__line = lineNo;
      yield decoded;
    }
  } finally {
    rl.close();
    stream.close();
  }
}

async function* readRecords(filePath) {
  const format = await detectInputFormat(filePath);

  if (format === 'csv') {
    for await (const record of readCsvRecords(filePath)) {
      yield record;
    }
    return;
  }

  for await (const record of readRawLogRecords(filePath)) {
    yield record;
  }
}

module.exports = {
  parseCsvLine,
  readCsvRecords,
  readRawLogRecords,
  readRecords,
  looksLikeCsvHeader,
};