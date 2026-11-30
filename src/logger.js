// ------------------------------------------------------------
// logger.js - security logging (proposal 5.6).
// Every important event is written to TWO places:
//   1. logs/security.log  (winston log file on the server)
//   2. the "logs" collection in the database (Admin can read it on the dashboard)
// Passwords and tokens are NEVER logged.
// ------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const winston = require('winston');
const config = require('./config');

fs.mkdirSync(config.dirs.logs, { recursive: true, mode: 0o700 });

const fileLogger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(winston.format.timestamp(), winston.format.json()),
  transports: [
    new winston.transports.File({ filename: path.join(config.dirs.logs, 'security.log') }),
    new winston.transports.Console({ format: winston.format.simple() }),
  ],
});

// Remove anything that looks like a secret before logging
const SECRET_KEYS = /pass|token|secret|authorization/i;
function clean(details) {
  if (!details || typeof details !== 'object') return undefined;
  const out = {};
  for (const [k, v] of Object.entries(details)) {
    if (SECRET_KEYS.test(k)) continue;
    out[k] = typeof v === 'string' ? v.slice(0, 200) : v;   // keep log lines short
  }
  return out;
}

// Get the visitor's IP address from the request
function ipOf(req) {
  return (req && (req.ip || (req.socket && req.socket.remoteAddress))) || 'unknown';
}

/**
 * logEvent({ action, req, userId, result, details })
 *  action : e.g. 'LOGIN_FAILED', 'GRADE_CHANGED', 'HARMFUL_FILE'
 *  result : 'success' | 'failed' | 'denied'
 */
async function logEvent({ action, req, userId, result = 'success', details }) {
  const entry = {
    userId: userId || (req && req.user && req.user.userId) || null,
    action,
    ipAddress: ipOf(req),
    result,
    details: clean(details) || null,
    createdAt: new Date().toISOString(),
  };
  fileLogger.info(entry);
  try {
    const db = require('./db');          // loaded here to avoid a circular require
    await db.create('logs', entry);
  } catch (err) {
    fileLogger.error({ action: 'LOG_WRITE_FAILED', message: err.message });
  }
}

module.exports = { logEvent, fileLogger, ipOf };
