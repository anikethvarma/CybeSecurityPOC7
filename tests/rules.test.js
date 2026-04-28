const test = require('node:test');
const assert = require('node:assert/strict');
const { matchOwaspRules } = require('../src/core/owaspRules');

test('matchOwaspRules detects SQL injection payload', () => {
  const matches = matchOwaspRules({
    url: '/login?user=admin\' OR 1=1 --',
    request: 'GET /login?user=admin\' OR 1=1 -- HTTP/1.1',
    query: 'user=admin\' OR 1=1 --',
    userAgent: 'curl/8.2',
  });

  assert.ok(matches.length > 0);
  assert.equal(matches[0].threatType, 'SQL Injection');
});

test('matchOwaspRules detects path traversal payload', () => {
  const matches = matchOwaspRules({
    url: '/download?file=../../etc/passwd',
    request: 'GET /download?file=../../etc/passwd HTTP/1.1',
    query: 'file=../../etc/passwd',
    userAgent: 'curl/8.2',
  });

  assert.ok(matches.some((item) => item.threatType === 'Path Traversal'));
});