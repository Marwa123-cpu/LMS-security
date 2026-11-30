// ------------------------------------------------------------
// auth.js - checks EVERY request (proposal 5.2 "Token check" and "Role checks").
//
// requireLogin : the token must be present, valid, not expired, and the
//                account must still be active. Then a NEW token (another 30
//                minutes) is sent back in the X-New-Token header. So the user
//                is logged out only after 30 minutes of NO activity.
// requireRole  : the user's role must be one of the allowed roles (RBAC).
// ------------------------------------------------------------
const db = require('../db');
const { verifyToken, signToken } = require('../security/tokens');
const { logEvent } = require('../logger');

async function requireLogin(req, res, next) {
  try {
    const header = req.get('Authorization') || '';
    const [type, token] = header.split(' ');
    if (type !== 'Bearer' || !token) {
      return res.status(401).json({ error: 'Please log in.' });
    }

    let payload;
    try {
      payload = verifyToken(token);
    } catch (err) {
      await logEvent({ action: 'TOKEN_REJECTED', req, result: 'denied', details: { reason: err.name } });
      return res.status(401).json({ error: 'Your session has expired. Please log in again.' });
    }

    const user = await db.get('users', payload.sub);
    // Account removed, disabled, or token cancelled (logout / password change)
    if (!user || !user.isActive || (user.tokenVersion || 0) !== payload.tv) {
      await logEvent({ action: 'TOKEN_REJECTED', req, userId: payload.sub, result: 'denied', details: { reason: 'revoked' } });
      return res.status(401).json({ error: 'Your session has expired. Please log in again.' });
    }

    // Keep only safe fields on the request (never the password hash)
    req.user = { userId: user.userId, fullName: user.fullName, email: user.email, role: user.role };
    res.set('X-New-Token', signToken(user));   // sliding 30-minute session
    next();
  } catch (err) {
    next(err);
  }
}

function requireRole(...allowedRoles) {
  return async (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      await logEvent({ action: 'ACCESS_DENIED', req, result: 'denied', details: { path: req.originalUrl } });
      return res.status(403).json({ error: 'You do not have permission to do this.' });
    }
    next();
  };
}

module.exports = { requireLogin, requireRole };
