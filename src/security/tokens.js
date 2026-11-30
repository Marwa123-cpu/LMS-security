// ------------------------------------------------------------
// tokens.js - the signed login token (JWT) (proposal 5.1 and 5.2).
// The token is signed with JWT_SECRET (from .env), so nobody can
// change it without the server noticing. It expires after 30 minutes.
// ------------------------------------------------------------
const jwt = require('jsonwebtoken');
const config = require('../config');

// "tv" (token version) lets the server cancel all old tokens of a user,
// e.g. on logout, password change, or when Admin disables the account.
function signToken(user) {
  return jwt.sign(
    { sub: user.userId, role: user.role, tv: user.tokenVersion || 0 },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: config.tokenLifetime }
  );
}

function verifyToken(token) {
  // Only HS256 is accepted (blocks the "alg: none" trick)
  return jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] });
}

module.exports = { signToken, verifyToken };
