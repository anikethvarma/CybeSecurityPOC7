const THREAT_TO_MITRE = {
  'Cross-Site Scripting': 'T1059.007',
  'Cross-Site Scripting (XSS)': 'T1059.007',
  'Sensitive Information Disclosure': 'T1552',
  'Broken Authentication': 'T1110',
  'Server-Side Template Injection (SSTI)': 'T1059',
  'Path Traversal': 'T1006',
  'OS Command Injection': 'T1059',
  CSRF: 'T1185',
  'Rate Limiting Bypass': 'T1499',
  IDOR: 'T1190',
  Clickjacking: 'T1185',
  'Insecure Input Validation': 'T1190',
  'Open Redirect': 'T1185',
  'Cache Deception': 'T1530',
  'Cache Poisoning': 'T1557',
  'Local File Inclusion (LFI)': 'T1006',
  'Server Side Request Forgery (SSRF)': 'T1190',
  'Hardcoded Credential Exposure': 'T1552',
  'Remote Code Execution (RCE)': 'T1203',
  'Authentication Failures': 'T1110',
  'Recon / Scanner Indicators': 'T1595',
  'SQL Injection': 'T1190',
  'Blind SQL Injection': 'T1190',
  'Command Injection': 'T1059',
  'SSRF Metadata Access': 'T1190',
  'Local/Remote File Inclusion': 'T1006',
  'Brute Force Attempt': 'T1110',
  'Credential Stuffing': 'T1110.004',
  'Anomalous Request Pattern': 'T1071',
};

const OWASP_TO_MITRE = {
  'A03: Injection': 'T1190',
  'A01: Broken Access Control': 'T1068',
  'A02: Cryptographic Failures': 'T1552',
  'A04: Insecure Design': 'T1499',
  'A05: Security Misconfiguration': 'T1557',
  'A07: Identification and Authentication Failures': 'T1110',
  'A09: Security Logging and Monitoring Failures': 'T1595',
  'A10: Server-Side Request Forgery': 'T1190',
};

function normalizeThreatName(threatType) {
  return String(threatType || '').trim();
}

function resolveMitreTechnique({ threatType, owaspCategory, fallback = 'T1595' }) {
  const normalized = normalizeThreatName(threatType);
  if (normalized && THREAT_TO_MITRE[normalized]) {
    return THREAT_TO_MITRE[normalized];
  }

  if (owaspCategory && OWASP_TO_MITRE[owaspCategory]) {
    return OWASP_TO_MITRE[owaspCategory];
  }

  return fallback;
}

module.exports = {
  resolveMitreTechnique,
};