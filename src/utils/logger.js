function formatContext(context = {}) {
  const keys = Object.keys(context);
  if (keys.length === 0) {
    return '';
  }

  const pairs = keys.map((key) => `${key}=${String(context[key])}`);
  return ` ${pairs.join(' ')}`;
}

function log(level, message, context) {
  const timestamp = new Date().toISOString();
  process.stdout.write(`[${timestamp}] [${level}] ${message}${formatContext(context)}\n`);
}

function info(message, context) {
  log('INFO', message, context);
}

function warn(message, context) {
  log('WARN', message, context);
}

function error(message, context) {
  log('ERROR', message, context);
}

module.exports = {
  info,
  warn,
  error,
};