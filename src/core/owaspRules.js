const RULES = [
  {
    id: 'BLIND_SQLI_TIME_BASED',
    threatType: 'Blind SQL Injection',
    owaspCategory: 'A03: Injection',
    severity: 'High',
    mitreTechnique: 'T1190',
    regex: /(?:\b(?:sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|case\s+when\s+\d+\s*=\s*\d+|if\s*\(\s*\d+\s*=\s*\d+)/i,
  },
  {
    id: 'SQLI_UNION_SELECT',
    threatType: 'SQL Injection',
    owaspCategory: 'A03: Injection',
    severity: 'High',
    mitreTechnique: 'T1190',
    regex: /(?:\bunion\b[\s\S]{0,30}\bselect\b|\bor\b\s+1=1\b|\bdrop\b\s+table\b|\binformation_schema\b|(?:'|%27)\s*or\s*(?:'1'='1|1=1))/i,
  },
  {
    id: 'XSS_SCRIPT',
    threatType: 'Cross-Site Scripting (XSS)',
    owaspCategory: 'A03: Injection',
    severity: 'High',
    mitreTechnique: 'T1059.007',
    regex: /(?:<script\b|<\/script>|javascript:|onerror=|onload=|document\.cookie|alert\s*\(|%3cscript)/i,
  },
  {
    id: 'SENSITIVE_INFO_DISCLOSURE',
    threatType: 'Sensitive Information Disclosure',
    owaspCategory: 'A02: Cryptographic Failures',
    severity: 'High',
    mitreTechnique: 'T1552',
    regex: /(?:-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----|\bAKIA[0-9A-Z]{16}\b|aws_secret_access_key|authorization:\s*basic\s+[A-Za-z0-9+/=]{12,}|\b(?:password|passwd|token|secret|api[_-]?key)=)/i,
  },
  {
    id: 'BROKEN_AUTH_INDICATOR',
    threatType: 'Broken Authentication',
    owaspCategory: 'A07: Identification and Authentication Failures',
    severity: 'High',
    mitreTechnique: 'T1110',
    regex: /(?:\blogin\b.{0,40}\b(?:bypass|admin=true|auth=0|debug=1)\b|jwt(?:_token)?=.*\bnone\b|session(?:id)?=\s*$|rememberme=1)/i,
  },
  {
    id: 'AUTH_FAILURES',
    threatType: 'Authentication Failures',
    owaspCategory: 'A07: Identification and Authentication Failures',
    severity: 'Medium',
    mitreTechnique: 'T1110',
    regex: /(?:\b(?:invalid|failed|failure|denied)\b.{0,30}\b(?:login|auth|password|credential)\b|\b(?:401|403)\b.{0,30}\b(?:login|auth|token|session)\b|SMAUTHREASON=[1-9])/i,
  },
  {
    id: 'SSTI_PAYLOAD',
    threatType: 'Server-Side Template Injection (SSTI)',
    owaspCategory: 'A03: Injection',
    severity: 'Critical',
    mitreTechnique: 'T1059',
    regex: /(?:\{\{[^}]{0,120}\}\}|\$\{[^}]{0,120}\}|<%=?[^%]{0,120}%>|#\{[^}]{0,120}\})/i,
  },
  {
    id: 'PATH_TRAVERSAL',
    threatType: 'Path Traversal',
    owaspCategory: 'A01: Broken Access Control',
    severity: 'High',
    mitreTechnique: 'T1006',
    regex: /(?:\.\.\/|\.\.\\|%2e%2e%2f|%252e%252e%252f)/i,
  },
  {
    id: 'LFI_INDICATOR',
    threatType: 'Local File Inclusion (LFI)',
    owaspCategory: 'A03: Injection',
    severity: 'High',
    mitreTechnique: 'T1006',
    regex: /(?:\b(?:php|data|expect|input|file|zip):\/\/|\/etc\/passwd|\/proc\/self\/environ|win\.ini|boot\.ini|php:\/\/filter|file=\.{0,2}\/)/i,
  },
  {
    id: 'CMD_INJECTION',
    threatType: 'OS Command Injection',
    owaspCategory: 'A03: Injection',
    severity: 'Critical',
    mitreTechnique: 'T1059',
    regex: /(?:;\s*(?:cat|ls|bash|sh|wget|curl|powershell|cmd|whoami|id)\b|\|\s*(?:cat|ls|bash|sh|wget|curl|powershell|cmd|whoami|id)\b|`[^`]{1,120}`|\$\([^)]{1,120}\)|&&\s*(?:cat|ls|bash|sh|wget|curl|powershell|cmd)\b)/i,
  },
  {
    id: 'RCE_PAYLOAD',
    threatType: 'Remote Code Execution (RCE)',
    owaspCategory: 'A03: Injection',
    severity: 'Critical',
    mitreTechnique: 'T1203',
    regex: /(?:\$\{jndi:[^}]+\}|runtime\.getruntime|system\(|exec\(|cmd(?:\.exe)?\/c|\/bin\/(?:bash|sh)|powershell\s+-enc|wget\s+https?:\/\/|curl\s+https?:\/\/)/i,
  },
  {
    id: 'CSRF_INDICATOR',
    threatType: 'CSRF',
    owaspCategory: 'A01: Broken Access Control',
    severity: 'Medium',
    mitreTechnique: 'T1185',
    regex: /(?:csrf(?:_token)?=(?:null|none|0|false|undefined)?|xsrf(?:_token)?=|state=(?:null|none|0)|sameSite=None)/i,
  },
  {
    id: 'RATE_LIMIT_BYPASS',
    threatType: 'Rate Limiting Bypass',
    owaspCategory: 'A04: Insecure Design',
    severity: 'Medium',
    mitreTechnique: 'T1499',
    regex: /(?:x-forwarded-for=|x-client-ip=|x-real-ip=|x-originating-ip=|(?:rate|limit|throttle)=(?:0|off|false)|retry_after=0|burst=\d{4,})/i,
  },
  {
    id: 'IDOR_INDICATOR',
    threatType: 'IDOR',
    owaspCategory: 'A01: Broken Access Control',
    severity: 'High',
    mitreTechnique: 'T1190',
    regex: /(?:\b(?:user|account|invoice|order|profile|document|file)(?:id|_id)?=\d+\b|\/(?:user|account|invoice|order|profile|document|file)\/\d+\b)/i,
  },
  {
    id: 'CLICKJACKING_INDICATOR',
    threatType: 'Clickjacking',
    owaspCategory: 'A05: Security Misconfiguration',
    severity: 'Medium',
    mitreTechnique: 'T1185',
    regex: /(?:x-frame-options|frame-ancestors|iframe|window\.top|window\.parent)/i,
  },
  {
    id: 'INPUT_VALIDATION_BYPASS',
    threatType: 'Insecure Input Validation',
    owaspCategory: 'A03: Injection',
    severity: 'Medium',
    mitreTechnique: 'T1190',
    regex: /(?:<[^>]{0,30}>|%3c|%3e|(?:'|"|%27|%22)\s*(?:;|--|\||\$\())/i,
  },
  {
    id: 'OPEN_REDIRECT',
    threatType: 'Open Redirect',
    owaspCategory: 'A01: Broken Access Control',
    severity: 'Medium',
    mitreTechnique: 'T1185',
    regex: /(?:\b(?:next|url|redirect|return|dest|destination|continue)=https?:\/\/|\b(?:next|redirect)=\/\/)/i,
  },
  {
    id: 'CACHE_DECEPTION',
    threatType: 'Cache Deception',
    owaspCategory: 'A05: Security Misconfiguration',
    severity: 'Medium',
    mitreTechnique: 'T1530',
    regex: /(?:\b(?:account|profile|dashboard|admin|user|api)\b[^?\s]*\.(?:css|js|jpg|png|gif|ico)(?:\?|$))/i,
  },
  {
    id: 'CACHE_POISONING',
    threatType: 'Cache Poisoning',
    owaspCategory: 'A05: Security Misconfiguration',
    severity: 'High',
    mitreTechnique: 'T1557',
    regex: /(?:x-forwarded-host|x-host|x-original-url|x-rewrite-url|cache-control:\s*public|max-age=\d{6,}|pragma:\s*cache)/i,
  },
  {
    id: 'SSRF_METADATA',
    threatType: 'Server Side Request Forgery (SSRF)',
    owaspCategory: 'A10: Server-Side Request Forgery',
    severity: 'Critical',
    mitreTechnique: 'T1190',
    regex: /(?:169\.254\.169\.254|metadata\.google\.internal|localhost(?::\d+)?\/|127\.0\.0\.1|0\.0\.0\.0|file:\/\/|gopher:\/\/|dict:\/\/|internal(?:\.|-)api)/i,
  },
  {
    id: 'HARDCODED_CRED_EXPOSURE',
    threatType: 'Hardcoded Credential Exposure',
    owaspCategory: 'A02: Cryptographic Failures',
    severity: 'High',
    mitreTechnique: 'T1552',
    regex: /(?:password\s*[:=]\s*[A-Za-z0-9!@#$%^&*._-]{6,}|api[_-]?key\s*[:=]\s*[A-Za-z0-9_\-]{8,}|secret\s*[:=]\s*[A-Za-z0-9_\-]{8,}|token\s*[:=]\s*[A-Za-z0-9_\-]{8,})/i,
  },
  {
    id: 'RECON_SCANNER',
    threatType: 'Recon / Scanner Indicators',
    owaspCategory: 'A09: Security Logging and Monitoring Failures',
    severity: 'Low',
    mitreTechnique: 'T1595',
    regex: /(?:sqlmap|nikto|nmap|masscan|zgrab|acunetix|wpscan|nessus|burpsuite|\/robots\.txt|\/sitemap\.xml|\/phpmyadmin|\/wp-admin|\/actuator|\/\.git\/|curl\/\d+|python-requests)/i,
  },
];

function matchOwaspRules(event) {
  const target = [event.url, event.request, event.userAgent, event.query].filter(Boolean).join(' ');
  const matches = [];

  for (const rule of RULES) {
    const matchedText = target.match(rule.regex);
    if (!matchedText) {
      continue;
    }

    matches.push({
      ruleId: rule.id,
      threatType: rule.threatType,
      owaspCategory: rule.owaspCategory,
      severity: rule.severity,
      mitreTechnique: rule.mitreTechnique,
      evidence: matchedText[0],
    });
  }

  return matches;
}

module.exports = {
  RULES,
  matchOwaspRules,
};