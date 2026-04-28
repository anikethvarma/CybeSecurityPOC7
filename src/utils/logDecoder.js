const SYSLOG_PREFIX_RE = /^(?:<(?<priority>\d+)>)?(?<syslog_timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?<syslog_host>\S+)\s+(?<program>[^\s\[]+)(?:\[(?<pid>\d+)\])?:\s*(?<message>.*)$/;

const APACHE_EXTENDED_RE = /^(?<client_ip>\S+)\s+(?<forwarded_ip>\S+)\s+(?<client_port>\d+)\s+(?<virtual_host>\S+)\s+(?<ident>\S+)\s+(?<auth_user>\S+)\s+\[(?<apache_timestamp>[^\]]+)\]\s+"(?<request>[^"]*)"\s+(?<status>\d{3})\s+(?<response_bytes>\S+)(?:\s+(?<duration>\S+))?(?:\s+"(?<referer>[^"]*)"\s+"(?<user_agent>[^"]*)")?.*$/;

const APACHE_COMMON_RE = /^(?<client_ip>\S+)\s+\S+\s+\S+\s+\[(?<apache_timestamp>[^\]]+)\]\s+"(?<request>[^"]*)"\s+(?<status>\d{3})\s+(?<response_bytes>\S+)(?:\s+"(?<referer>[^"]*)"\s+"(?<user_agent>[^"]*)")?.*$/;

const MONTHS = {
  Jan: '01',
  Feb: '02',
  Mar: '03',
  Apr: '04',
  May: '05',
  Jun: '06',
  Jul: '07',
  Aug: '08',
  Sep: '09',
  Oct: '10',
  Nov: '11',
  Dec: '12',
};

function normalizeDash(value) {
  if (value === undefined || value === null) {
    return '';
  }

  const normalized = String(value).trim();
  return normalized === '-' ? '' : normalized;
}

function normalizeApacheTimestamp(rawTimestamp) {
  const input = String(rawTimestamp || '').trim();
  const match = input.match(/^(\d{1,2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$/);
  if (!match) {
    return input;
  }

  const [, day, month, year, hour, minute, second, tz] = match;
  const monthValue = MONTHS[month];
  if (!monthValue) {
    return input;
  }

  const tzWithColon = `${tz.slice(0, 3)}:${tz.slice(3)}`;
  const iso = `${year}-${monthValue}-${day.padStart(2, '0')}T${hour}:${minute}:${second}${tzWithColon}`;
  const date = new Date(iso);

  if (Number.isNaN(date.getTime())) {
    return input;
  }

  return date.toISOString();
}

function parseRequestLine(request) {
  const input = String(request || '').trim();
  const match = input.match(/^(?<method>[A-Z]+)\s+(?<url>\S+)(?:\s+HTTP\/(?<version>[0-9.]+))?$/);
  if (!match || !match.groups) {
    return {
      method: '',
      url: '',
      http_version: '',
    };
  }

  return {
    method: match.groups.method || '',
    url: match.groups.url || '',
    http_version: match.groups.version || '',
  };
}

function applyApacheGroups(groups) {
  const request = normalizeDash(groups.request);
  const requestParts = parseRequestLine(request);

  return {
    client_ip: normalizeDash(groups.client_ip),
    source_ip: normalizeDash(groups.client_ip),
    forwarded_ip: normalizeDash(groups.forwarded_ip),
    client_port: normalizeDash(groups.client_port),
    host: normalizeDash(groups.virtual_host),
    ident: normalizeDash(groups.ident),
    auth_user: normalizeDash(groups.auth_user),
    timestamp: normalizeApacheTimestamp(groups.apache_timestamp),
    request,
    method: requestParts.method,
    url: requestParts.url,
    http_version: requestParts.http_version,
    status: normalizeDash(groups.status),
    response_bytes: normalizeDash(groups.response_bytes),
    duration: normalizeDash(groups.duration),
    referer: normalizeDash(groups.referer),
    user_agent: normalizeDash(groups.user_agent),
  };
}

function parseApacheMessage(message) {
  const extended = message.match(APACHE_EXTENDED_RE);
  if (extended && extended.groups) {
    return applyApacheGroups(extended.groups);
  }

  const common = message.match(APACHE_COMMON_RE);
  if (common && common.groups) {
    return applyApacheGroups(common.groups);
  }

  return null;
}

function parseFallback(message) {
  const quotedSegments = Array.from(message.matchAll(/"([^"]*)"/g)).map((match) => match[1]);
  const requestCandidate =
    quotedSegments.find((entry) => /HTTP\/[0-9.]+/.test(entry)) ||
    quotedSegments.find((entry) => /^[A-Z]+\s+\S+/.test(entry)) ||
    '';

  const requestParts = parseRequestLine(requestCandidate);
  const bracketTimestamp = message.match(/\[([^\]]+)\]/);
  const statusBytes = message.match(/"[^"]*"\s+(\d{3})\s+(\S+)/);
  const ipMatches = message.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || [];

  const event = {
    request: requestCandidate,
    method: requestParts.method,
    url: requestParts.url,
    http_version: requestParts.http_version,
  };

  if (ipMatches.length > 0) {
    event.client_ip = ipMatches[0];
    event.source_ip = ipMatches[0];
  }
  if (ipMatches.length > 1) {
    event.forwarded_ip = ipMatches[1];
  }

  if (bracketTimestamp && bracketTimestamp[1]) {
    event.timestamp = normalizeApacheTimestamp(bracketTimestamp[1]);
  }

  if (statusBytes) {
    event.status = statusBytes[1];
    event.response_bytes = normalizeDash(statusBytes[2]);
  }

  if (quotedSegments.length >= 2) {
    event.referer = normalizeDash(quotedSegments[1]);
  }
  if (quotedSegments.length >= 3) {
    event.user_agent = normalizeDash(quotedSegments[2]);
  }

  return Object.keys(event).length > 0 ? event : null;
}

function looksLikeRawLogLine(line) {
  const input = String(line || '').trim();
  if (!input) {
    return false;
  }

  if (/^<\d+>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+(?:\[\d+\])?:/.test(input)) {
    return true;
  }

  if (/\[[0-9]{1,2}\/[A-Za-z]{3}\/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2}\s+[+-][0-9]{4}\]\s+"[A-Z]+\s+\S+\s+HTTP\/[0-9.]+"/.test(input)) {
    return true;
  }

  if (/httpd\[\d+\]:/.test(input) && /"[A-Z]+\s+\S+\s+HTTP\/[0-9.]+"/.test(input)) {
    return true;
  }

  return false;
}

function decodeRawLogLine(line) {
  const input = String(line || '').trim();
  if (!input) {
    return null;
  }

  const decoded = {
    message: input,
    raw_line: input,
  };

  let body = input;
  const syslogMatch = input.match(SYSLOG_PREFIX_RE);

  if (syslogMatch && syslogMatch.groups) {
    body = syslogMatch.groups.message || '';
    decoded.syslog_priority = normalizeDash(syslogMatch.groups.priority);
    decoded.syslog_timestamp = normalizeDash(syslogMatch.groups.syslog_timestamp);
    decoded.syslog_host = normalizeDash(syslogMatch.groups.syslog_host);
    decoded.program = normalizeDash(syslogMatch.groups.program);
    decoded.pid = normalizeDash(syslogMatch.groups.pid);
    decoded.message = body || input;
  }

  const apacheParsed = parseApacheMessage(body);
  if (apacheParsed) {
    return {
      ...decoded,
      ...apacheParsed,
    };
  }

  const fallback = parseFallback(body);
  if (fallback) {
    return {
      ...decoded,
      ...fallback,
    };
  }

  return decoded;
}

module.exports = {
  decodeRawLogLine,
  looksLikeRawLogLine,
};