import re
from typing import List, Dict, Any

RULES = [
    {
        "id": "BLIND_SQLI_TIME_BASED",
        "threat_type": "Blind SQL Injection",
        "owasp": "A03: Injection",
        "severity": "High",
        "mitre": "T1190",
        "regex": re.compile(r'(?:\b(?:sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|case\s+when\s+\d+\s*=\s*\d+|if\s*\(\s*\d+\s*=\s*\d+)', re.I),
    },
    {
        "id": "SQLI_UNION_SELECT",
        "threat_type": "SQL Injection",
        "owasp": "A03: Injection",
        "severity": "High",
        "mitre": "T1190",
        "regex": re.compile(r'(?:\bunion\b[\s\S]{0,30}\bselect\b|\bor\b\s+1=1\b|\bdrop\b\s+table\b|\binformation_schema\b|(?:\'|%27)\s*or\s*(?:\'1\'\=\'1|1=1))', re.I),
    },
    {
        "id": "XSS_SCRIPT",
        "threat_type": "Cross-Site Scripting (XSS)",
        "owasp": "A03: Injection",
        "severity": "High",
        "mitre": "T1059.007",
        "regex": re.compile(r'(?:<script\b|</script>|javascript:|onerror=|onload=|document\.cookie|alert\s*\(|%3cscript)', re.I),
    },
    {
        "id": "SENSITIVE_INFO_DISCLOSURE",
        "threat_type": "Sensitive Information Disclosure",
        "owasp": "A02: Cryptographic Failures",
        "severity": "High",
        "mitre": "T1552",
        "regex": re.compile(r'(?:-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----|\bAKIA[0-9A-Z]{16}\b|aws_secret_access_key|authorization:\s*basic\s+[A-Za-z0-9+/=]{12,}|\b(?:password|passwd|token|secret|api[_-]?key)=)', re.I),
    },
    {
        "id": "BROKEN_AUTH_INDICATOR",
        "threat_type": "Broken Authentication",
        "owasp": "A07: Identification and Authentication Failures",
        "severity": "High",
        "mitre": "T1110",
        "regex": re.compile(r'(?:\blogin\b.{0,40}\b(?:bypass|admin=true|auth=0|debug=1)\b|jwt(?:_token)?=.*\bnone\b|session(?:id)?=\s*$|rememberme=1)', re.I),
    },
    {
        "id": "AUTH_FAILURES",
        "threat_type": "Authentication Failures",
        "owasp": "A07: Identification and Authentication Failures",
        "severity": "Medium",
        "mitre": "T1110",
        "regex": re.compile(r'(?:\b(?:invalid|failed|failure|denied)\b.{0,30}\b(?:login|auth|password|credential)\b|\b(?:401|403)\b.{0,30}\b(?:login|auth|token|session)\b|SMAUTHREASON=[1-9])', re.I),
    },
    {
        "id": "SSTI_PAYLOAD",
        "threat_type": "Server-Side Template Injection (SSTI)",
        "owasp": "A03: Injection",
        "severity": "Critical",
        "mitre": "T1059",
        "regex": re.compile(r'(?:\{\{[^}]{0,120}\}\}|\$\{[^}]{0,120}\}|<%=?[^%]{0,120}%>|#\{[^}]{0,120}\})', re.I),
    },
    {
        "id": "PATH_TRAVERSAL",
        "threat_type": "Path Traversal",
        "owasp": "A01: Broken Access Control",
        "severity": "High",
        "mitre": "T1006",
        "regex": re.compile(r'(?:\.\./|\.\\\\|%2e%2e%2f|%252e%252e%252f)', re.I),
    },
    {
        "id": "LFI_INDICATOR",
        "threat_type": "Local File Inclusion (LFI)",
        "owasp": "A03: Injection",
        "severity": "High",
        "mitre": "T1006",
        "regex": re.compile(r'(?:\b(?:php|data|expect|input|file|zip)://|/etc/passwd|/proc/self/environ|win\.ini|boot\.ini|php://filter|file=\.{0,2}/)', re.I),
    },
    {
        "id": "CMD_INJECTION",
        "threat_type": "OS Command Injection",
        "owasp": "A03: Injection",
        "severity": "Critical",
        "mitre": "T1059",
        "regex": re.compile(r'(?:;\s*(?:cat|ls|bash|sh|wget|curl|powershell|cmd|whoami|id)\b|\|\s*(?:cat|ls|bash|sh|wget|curl|powershell|cmd|whoami|id)\b|`[^`]{1,120}`|\$\([^)]{1,120}\)|&&\s*(?:cat|ls|bash|sh|wget|curl|powershell|cmd)\b)', re.I),
    },
    {
        "id": "RCE_PAYLOAD",
        "threat_type": "Remote Code Execution (RCE)",
        "owasp": "A03: Injection",
        "severity": "Critical",
        "mitre": "T1203",
        "regex": re.compile(r'(?:\$\{jndi:[^}]+\}|runtime\.getruntime|system\(|exec\(|cmd(?:\.exe)?/c|/bin/(?:bash|sh)|powershell\s+-enc|wget\s+https?://|curl\s+https?://)', re.I),
    },
    {
        "id": "CSRF_INDICATOR",
        "threat_type": "CSRF",
        "owasp": "A01: Broken Access Control",
        "severity": "Medium",
        "mitre": "T1185",
        "regex": re.compile(r'(?:csrf(?:_token)?=(?:null|none|0|false|undefined)?|xsrf(?:_token)?=|state=(?:null|none|0)|sameSite=None)', re.I),
    },
    {
        "id": "RATE_LIMIT_BYPASS",
        "threat_type": "Rate Limiting Bypass",
        "owasp": "A04: Insecure Design",
        "severity": "Medium",
        "mitre": "T1499",
        "regex": re.compile(r'(?:x-forwarded-for=|x-client-ip=|x-real-ip=|x-originating-ip=|(?:rate|limit|throttle)=(?:0|off|false)|retry_after=0|burst=\d{4,})', re.I),
    },
    {
        "id": "IDOR_INDICATOR",
        "threat_type": "IDOR",
        "owasp": "A01: Broken Access Control",
        "severity": "High",
        "mitre": "T1190",
        "regex": re.compile(r'(?:\b(?:user|account|invoice|order|profile|document|file)(?:id|_id)?=\d+\b|/(?:user|account|invoice|order|profile|document|file)/\d+\b)', re.I),
    },
    {
        "id": "CLICKJACKING_INDICATOR",
        "threat_type": "Clickjacking",
        "owasp": "A05: Security Misconfiguration",
        "severity": "Medium",
        "mitre": "T1185",
        "regex": re.compile(r'(?:x-frame-options|frame-ancestors|iframe|window\.top|window\.parent)', re.I),
    },
    {
        "id": "INPUT_VALIDATION_BYPASS",
        "threat_type": "Insecure Input Validation",
        "owasp": "A03: Injection",
        "severity": "Medium",
        "mitre": "T1190",
        "regex": re.compile(r'(?:<[^>]{0,30}>|%3c|%3e|(?:\'|"|%27|%22)\s*(?:;|--|\||\$\())', re.I),
    },
    {
        "id": "OPEN_REDIRECT",
        "threat_type": "Open Redirect",
        "owasp": "A01: Broken Access Control",
        "severity": "Medium",
        "mitre": "T1185",
        "regex": re.compile(r'(?:\b(?:next|url|redirect|return|dest|destination|continue)=https?://|\b(?:next|redirect)=//)', re.I),
    },
    {
        "id": "CACHE_DECEPTION",
        "threat_type": "Cache Deception",
        "owasp": "A05: Security Misconfiguration",
        "severity": "Medium",
        "mitre": "T1530",
        "regex": re.compile(r'(?:\b(?:account|profile|dashboard|admin|user|api)\b[^?\s]*\.(?:css|js|jpg|png|gif|ico)(?:\?|$))', re.I),
    },
    {
        "id": "CACHE_POISONING",
        "threat_type": "Cache Poisoning",
        "owasp": "A05: Security Misconfiguration",
        "severity": "High",
        "mitre": "T1557",
        "regex": re.compile(r'(?:x-forwarded-host|x-host|x-original-url|x-rewrite-url|cache-control:\s*public|max-age=\d{6,}|pragma:\s*cache)', re.I),
    },
    {
        "id": "SSRF_METADATA",
        "threat_type": "Server Side Request Forgery (SSRF)",
        "owasp": "A10: Server-Side Request Forgery",
        "severity": "Critical",
        "mitre": "T1190",
        "regex": re.compile(r'(?:169\.254\.169\.254|metadata\.google\.internal|localhost(?::\d+)?/|127\.0\.0\.1|0\.0\.0\.0|file://|gopher://|dict://|internal(?:\.|-)api)', re.I),
    },
    {
        "id": "HARDCODED_CRED_EXPOSURE",
        "threat_type": "Hardcoded Credential Exposure",
        "owasp": "A02: Cryptographic Failures",
        "severity": "High",
        "mitre": "T1552",
        "regex": re.compile(r'(?:password\s*[:=]\s*[A-Za-z0-9!@#$%^&*._-]{6,}|api[_-]?key\s*[:=]\s*[A-Za-z0-9_\-]{8,}|secret\s*[:=]\s*[A-Za-z0-9_\-]{8,}|token\s*[:=]\s*[A-Za-z0-9_\-]{8,})', re.I),
    },
    {
        "id": "RECON_SCANNER",
        "threat_type": "Recon / Scanner Indicators",
        "owasp": "A09: Security Logging and Monitoring Failures",
        "severity": "Low",
        "mitre": "T1595",
        "regex": re.compile(r'(?:sqlmap|nikto|nmap|masscan|zgrab|acunetix|wpscan|nessus|burpsuite|/robots\.txt|/sitemap\.xml|/phpmyadmin|/wp-admin|/actuator|/\.git/|curl/\d+|python-requests)', re.I),
    },
]


def match_rules(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    target = " ".join(
        [
            str(event.get("url") or ""),
            str(event.get("request") or ""),
            str(event.get("user_agent") or ""),
            str(event.get("query") or ""),
        ]
    )
    matches = []
    for rule in RULES:
        m = rule["regex"].search(target)
        if not m:
            continue
        matches.append({
            "rule_id": rule["id"],
            "threat_type": rule["threat_type"],
            "severity": rule["severity"],
            "owasp": rule["owasp"],
            "mitre": rule["mitre"],
            "evidence": m.group(0),
        })
    return matches
