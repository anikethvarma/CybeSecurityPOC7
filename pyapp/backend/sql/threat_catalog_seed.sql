INSERT OR IGNORE INTO threat_taxonomy (created_at, updated_at, canonical_name, attack_kind_summary, status, metadata_json) VALUES
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Authentication Failures', 'Authentication Failures', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Blind SQL Injection', 'Blind SQL Injection', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Broken Authentication', 'Broken Authentication', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'CSRF', 'CSRF', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Cache Deception', 'Cache Deception', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Cache Poisoning', 'Cache Poisoning', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Clickjacking', 'Clickjacking', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Cross-Site Scripting (XSS)', 'XSS', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Hardcoded Credential Exposure', 'Hardcoded Credential Exposure', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'IDOR', 'IDOR', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Insecure Input Validation', 'Insecure Input Validation', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Local File Inclusion (LFI)', 'Local File Inclusion (LFI)', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'OS Command Injection', 'OS Command Injection', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Open Redirect', 'Open Redirect', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Path Traversal', 'Path Traversal', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Rate Limiting Bypass', 'Rate Limiting Bypass', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Recon / Scanner Indicators', 'Recon / Scanner Indicators', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Remote Code Execution (RCE)', 'Remote Code Execution (RCE)', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'SQL Injection', 'SQL Injection', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Sensitive Information Disclosure', 'Sensitive Information Disclosure', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Server Side Request Forgery (SSRF)', 'Server Side Request Forgery (SSRF)', 'active', '{"seeded": true, "source": "sql-seed"}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Server-Side Template Injection (SSTI)', 'Server-Side Template Injection (SSTI)', 'active', '{"seeded": true, "source": "sql-seed"}');

INSERT OR IGNORE INTO field_gate_profile (created_at, updated_at, field_name, description, profile_json) VALUES
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'HTTPMethod', 'HTTP method gates.', '{"operators":["eq","in"]}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'SrcIP', 'Source IP gates and suppressors.', '{"operators":["eq","ne","missing","present","cidr_private","cidr_public"]}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'URL', 'Primary HTTP URL regex matching.', '{"operators":["regex","contains","eq","missing","present"]}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'responsecode', 'Status code policies such as 2xx, 3xx, 4xx, 5xx.', '{"operators":["eq","status_class","in"]}'),
  (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'domain', 'Domain based gates or suppressors.', '{"operators":["eq","ne","contains","missing","present"]}');

INSERT INTO threat_rule (
  created_at,
  updated_at,
  threat_type,
  attack_kind,
  target_field,
  regex,
  flags,
  field_weights_json,
  required_conditions_json,
  suppressor_conditions_json,
  status_code_policy_json,
  validation_stats_json,
  enabled,
  last_validated_at,
  metadata_json
)
SELECT
  CURRENT_TIMESTAMP,
  CURRENT_TIMESTAMP,
  'Cross-Site Scripting (XSS)',
  'XSS',
  'URL',
  '(?i)(?:<script|%3cscript|javascript:|onerror=|onload=)',
  'IGNORECASE',
  '{"URL":0.82,"responsecode":0.18}',
  '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]',
  '[{"field":"SrcIP","operator":"missing"}]',
  '{"allow":["4xx","5xx"],"suppress":["2xx"]}',
  '{"match_count":1,"false_match_count":0,"seeded":true}',
  1,
  CURRENT_TIMESTAMP,
  '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (
  SELECT 1 FROM threat_rule WHERE threat_type = 'Cross-Site Scripting (XSS)' AND target_field = 'URL' AND regex = '(?i)(?:<script|%3cscript|javascript:|onerror=|onload=)'
);

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Sensitive Information Disclosure', 'Sensitive Information Disclosure', 'URL', '(?i)(?:password|passwd|token|secret|api[_-]?key|authorization)=.{1,}', 'IGNORECASE', '{"URL":0.76,"responsecode":0.14,"SrcIP":0.10}', '[{"field":"responsecode","operator":"status_class","value":"2xx"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Sensitive Information Disclosure' AND target_field = 'URL' AND regex = '(?i)(?:password|passwd|token|secret|api[_-]?key|authorization)=.{1,}');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Broken Authentication', 'Broken Authentication', 'URL', '(?i)(?:auth=0|admin=true|rememberme=1|bypass_auth)', 'IGNORECASE', '{"URL":0.74,"responsecode":0.16,"SrcIP":0.10}', '[{"field":"responsecode","operator":"status_class","value":"2xx"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Broken Authentication' AND target_field = 'URL' AND regex = '(?i)(?:auth=0|admin=true|rememberme=1|bypass_auth)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Server-Side Template Injection (SSTI)', 'Server-Side Template Injection (SSTI)', 'URL', '(?i)(?:\\{\\{.*\\}\\}|\\$\\{.*\\}|<%=?\\s*.*\\s*%>)', 'IGNORECASE', '{"URL":0.81,"responsecode":0.12}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["5xx","4xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Server-Side Template Injection (SSTI)' AND target_field = 'URL' AND regex = '(?i)(?:\\{\\{.*\\}\\}|\\$\\{.*\\}|<%=?\\s*.*\\s*%>)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Path Traversal', 'Path Traversal', 'URL', '(?i)(?:\\.\\./|\\.%2f|%2e%2e%2f){2,}', 'IGNORECASE', '{"URL":0.84,"responsecode":0.14}', '[{"field":"HTTPMethod","operator":"eq","value":"GET"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["4xx","5xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Path Traversal' AND target_field = 'URL' AND regex = '(?i)(?:\\.\\./|\\.%2f|%2e%2e%2f){2,}');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'OS Command Injection', 'OS Command Injection', 'URL', '(?i)(?:;\\s*(?:whoami|id|uname|cat|ls|bash|sh)|&&|\\|\\||`|\\$\\(|invoke-webrequest|iex|downloadstring|wget|curl|webclient|powershell(?:\\.exe)?)', 'IGNORECASE', '{"URL":0.88,"responsecode":0.12}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["5xx","4xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'OS Command Injection' AND target_field = 'URL' AND regex = '(?i)(?:;\\s*(?:whoami|id|uname|cat|ls|bash|sh)|&&|\\|\\||`|\\$\\(|invoke-webrequest|iex|downloadstring|wget|curl|webclient|powershell(?:\\.exe)?)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'CSRF', 'CSRF', 'URL', '(?i)(?:csrf(?:_|-)?token=(?:&|$)|state=null|origin=null)', 'IGNORECASE', '{"URL":0.70,"HTTPMethod":0.18,"responsecode":0.12}', '[{"field":"HTTPMethod","operator":"eq","value":"POST"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'CSRF' AND target_field = 'URL' AND regex = '(?i)(?:csrf(?:_|-)?token=(?:&|$)|state=null|origin=null)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Rate Limiting Bypass', 'Rate Limiting Bypass', 'URL', '(?i)(?:limit=0|throttle=0|burst=\\d{3,}|rate_limit=off)', 'IGNORECASE', '{"URL":0.73,"responsecode":0.12}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Rate Limiting Bypass' AND target_field = 'URL' AND regex = '(?i)(?:limit=0|throttle=0|burst=\\d{3,}|rate_limit=off)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'IDOR', 'IDOR', 'URL', '(?i)(?:document_id|object_id|account_id|user_id)=\\d{2,}', 'IGNORECASE', '{"URL":0.66,"responsecode":0.16,"SrcIP":0.10}', '[{"field":"responsecode","operator":"status_class","value":"2xx"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'IDOR' AND target_field = 'URL' AND regex = '(?i)(?:document_id|object_id|account_id|user_id)=\\d{2,}');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Clickjacking', 'Clickjacking', 'URL', '(?i)(?:iframe=|x-frame-options=disabled|frame-ancestors\\s+\\*)', 'IGNORECASE', '{"URL":0.68,"responsecode":0.10}', '[{"field":"responsecode","operator":"status_class","value":"2xx"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Clickjacking' AND target_field = 'URL' AND regex = '(?i)(?:iframe=|x-frame-options=disabled|frame-ancestors\\s+\\*)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Insecure Input Validation', 'Insecure Input Validation', 'URL', '(?i)(?:[''"'';><|]{2,}|%27(?:%20)?or(?:%20)?1=1)', 'IGNORECASE', '{"URL":0.72,"responsecode":0.08}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[]', '{"allow":["4xx","5xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Insecure Input Validation' AND target_field = 'URL' AND regex = '(?i)(?:[''"'';><|]{2,}|%27(?:%20)?or(?:%20)?1=1)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Open Redirect', 'Open Redirect', 'URL', '(?i)(?:url|next|redirect|return)=https?://', 'IGNORECASE', '{"URL":0.78,"responsecode":0.14}', '[{"field":"responsecode","operator":"status_class","value":"3xx"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["3xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Open Redirect' AND target_field = 'URL' AND regex = '(?i)(?:url|next|redirect|return)=https?://');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Cache Deception', 'Cache Deception', 'URL', '(?i)/[^?]+\\.(?:css|js|png|jpg|ico)\\?.+', 'IGNORECASE', '{"URL":0.74,"responsecode":0.10}', '[{"field":"responsecode","operator":"status_class","value":"2xx"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Cache Deception' AND target_field = 'URL' AND regex = '(?i)/[^?]+\\.(?:css|js|png|jpg|ico)\\?.+');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Cache Poisoning', 'Cache Poisoning', 'URL', '(?i)(?:x-forwarded-host|x-original-url|x-rewrite-url|x-host)=.+', 'IGNORECASE', '{"URL":0.79,"responsecode":0.10}', '[{"field":"responsecode","operator":"status_class","value":"2xx"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Cache Poisoning' AND target_field = 'URL' AND regex = '(?i)(?:x-forwarded-host|x-original-url|x-rewrite-url|x-host)=.+');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Local File Inclusion (LFI)', 'Local File Inclusion (LFI)', 'URL', '(?i)(?:page|file|path|include)=.*(?:/etc/passwd|win\\.ini|\\.{2}/)', 'IGNORECASE', '{"URL":0.86,"responsecode":0.10}', '[{"field":"HTTPMethod","operator":"eq","value":"GET"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["5xx","4xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Local File Inclusion (LFI)' AND target_field = 'URL' AND regex = '(?i)(?:page|file|path|include)=.*(?:/etc/passwd|win\\.ini|\\.{2}/)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Server Side Request Forgery (SSRF)', 'Server Side Request Forgery (SSRF)', 'URL', '(?i)(?:169\\.254\\.169\\.254|localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|metadata\\.google\\.internal)', 'IGNORECASE', '{"URL":0.83,"responsecode":0.10}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx","4xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Server Side Request Forgery (SSRF)' AND target_field = 'URL' AND regex = '(?i)(?:169\\.254\\.169\\.254|localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|metadata\\.google\\.internal)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Hardcoded Credential Exposure', 'Hardcoded Credential Exposure', 'URL', '(?i)(?:api[_-]?key|secret|access[_-]?key|private[_-]?key)=.{4,}', 'IGNORECASE', '{"URL":0.80,"responsecode":0.08}', '[{"field":"responsecode","operator":"status_class","value":"2xx"}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["2xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Hardcoded Credential Exposure' AND target_field = 'URL' AND regex = '(?i)(?:api[_-]?key|secret|access[_-]?key|private[_-]?key)=.{4,}');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Remote Code Execution (RCE)', 'Remote Code Execution (RCE)', 'URL', '(?i)(?:\\$\\{jndi:|Runtime\\.getRuntime|ProcessBuilder|cmd\\.exe|/bin/sh)', 'IGNORECASE', '{"URL":0.90,"responsecode":0.10}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["5xx","4xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Remote Code Execution (RCE)' AND target_field = 'URL' AND regex = '(?i)(?:\\$\\{jndi:|Runtime\\.getRuntime|ProcessBuilder|cmd\\.exe|/bin/sh)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Authentication Failures', 'Authentication Failures', 'URL', '(?i)(?:unauthorized|invalid[_-]?login|login[_-]?failed|account[_-]?locked)', 'IGNORECASE', '{"URL":0.62,"responsecode":0.26}', '[{"field":"responsecode","operator":"eq","value":"401"}]', '[]', '{"allow":["4xx"],"boost":{"4xx":0.05}}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Authentication Failures' AND target_field = 'URL' AND regex = '(?i)(?:unauthorized|invalid[_-]?login|login[_-]?failed|account[_-]?locked)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Recon / Scanner Indicators', 'Recon / Scanner Indicators', 'URL', '(?i)(?:/scan\\b|module=nikto|sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster)', 'IGNORECASE', '{"URL":0.84,"responsecode":0.08}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[]', '{"allow":["2xx","4xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Recon / Scanner Indicators' AND target_field = 'URL' AND regex = '(?i)(?:/scan\\b|module=nikto|sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster)');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'SQL Injection', 'SQL Injection', 'URL', '(?i)(?:union\\s+select|@@version|or\\s+1=1|information_schema|sleep\\s*\\()', 'IGNORECASE', '{"URL":0.88,"responsecode":0.12}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["5xx","4xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'SQL Injection' AND target_field = 'URL' AND regex = '(?i)(?:union\\s+select|@@version|or\\s+1=1|information_schema|sleep\\s*\\()');

INSERT INTO threat_rule (created_at, updated_at, threat_type, attack_kind, target_field, regex, flags, field_weights_json, required_conditions_json, suppressor_conditions_json, status_code_policy_json, validation_stats_json, enabled, last_validated_at, metadata_json)
SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'Blind SQL Injection', 'Blind SQL Injection', 'URL', '(?i)(?:sleep\\s*\\(|benchmark\\s*\\(|waitfor\\s+delay|if\\s*\\(.*?sleep)', 'IGNORECASE', '{"URL":0.89,"responsecode":0.10}', '[{"field":"HTTPMethod","operator":"in","value":["GET","POST"]}]', '[{"field":"SrcIP","operator":"missing"}]', '{"allow":["5xx","4xx"]}', '{"match_count":1,"false_match_count":0,"seeded":true}', 1, CURRENT_TIMESTAMP, '{"seeded":true,"source":"sql-seed"}'
WHERE NOT EXISTS (SELECT 1 FROM threat_rule WHERE threat_type = 'Blind SQL Injection' AND target_field = 'URL' AND regex = '(?i)(?:sleep\\s*\\(|benchmark\\s*\\(|waitfor\\s+delay|if\\s*\\(.*?sleep)');
