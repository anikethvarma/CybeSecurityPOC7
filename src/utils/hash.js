const crypto = require('node:crypto');

function hashValue(value, salt) {
  return crypto
    .createHash('sha256')
    .update(String(value || ''))
    .update('|')
    .update(String(salt || ''))
    .digest('hex')
    .slice(0, 16);
}

module.exports = {
  hashValue,
};