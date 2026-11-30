// ------------------------------------------------------------
// common.js - small middlewares used by all routes.
// ------------------------------------------------------------
const { validationResult } = require('express-validator');
const { logEvent, fileLogger } = require('../logger');

// Proposal 5.1: every request to the backend is a POST request.
// Any other method on /api (GET, PUT, DELETE...) is refused.
function postOnly(req, res, next) {
  if (req.method !== 'POST') {
    return res.status(405).set('Allow', 'POST').json({ error: 'Only POST requests are allowed.' });
  }
  next();
}

// Proposal 5.2: server-side input validation with express-validator.
// If any rule fails, the request stops here with a general message.
async function checkInput(req, res, next) {
  const result = validationResult(req);
  if (!result.isEmpty()) {
    const fields = [...new Set(result.array().map((e) => e.path))];
    await logEvent({ action: 'INPUT_REJECTED', req, result: 'denied', details: { path: req.originalUrl, fields: fields.join(',') } });
    return res.status(400).json({ error: 'Some of the information is missing or not valid.', fields });
  }
  next();
}

// Proposal 5.2: safe error messages. The user sees a general message;
// the real details go only to the log file.
// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, next) {
  if (err.type === 'entity.parse.failed' || err.type === 'entity.too.large') {
    return res.status(400).json({ error: 'Invalid request.' });
  }
  if (err.code === 'LIMIT_FILE_SIZE') {
    return res.status(400).json({ error: 'The file is too large (maximum 10 MB).' });
  }
  if (err.code && String(err.code).startsWith('LIMIT_')) {
    return res.status(400).json({ error: 'Invalid upload.' });
  }
  fileLogger.error({ action: 'SERVER_ERROR', path: req.originalUrl, message: err.message, stack: err.stack });
  res.status(500).json({ error: 'Something went wrong. Please try again later.' });
}

// Wraps async route handlers so errors go to errorHandler
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// Remove secret fields before sending a user to the browser
function publicUser(u) {
  return {
    userId: u.userId,
    fullName: u.fullName,
    email: u.email,
    role: u.role,
    isActive: Boolean(u.isActive),
    pendingApproval: Boolean(u.pendingApproval),
    locked: Boolean(u.lockUntil && new Date(u.lockUntil) > new Date()),
    createdAt: u.createdAt,
  };
}

module.exports = { postOnly, checkInput, errorHandler, wrap, publicUser };
