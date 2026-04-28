const test = require('node:test');
const assert = require('node:assert/strict');
const { parseCsvLine } = require('../src/utils/csv');

test('parseCsvLine handles quoted commas and escaped quotes', () => {
  const line = '2026-03-05T10:00:00Z,"10.0.0.1","GET","/path?q=one,two",200,"Agent ""X""",123';
  const parsed = parseCsvLine(line);

  assert.equal(parsed[0], '2026-03-05T10:00:00Z');
  assert.equal(parsed[1], '10.0.0.1');
  assert.equal(parsed[3], '/path?q=one,two');
  assert.equal(parsed[5], 'Agent "X"');
  assert.equal(parsed[6], '123');
});