// ------------------------------------------------------------
// passwords.js - password rules and hashing (proposal 5.2 and 5.5).
// bcryptjs is a pure-JavaScript version of bcrypt (same algorithm,
// no native build needed). Passwords are NEVER stored as plain text.
// ------------------------------------------------------------
const bcrypt = require('bcryptjs');

const COST = 12;   // how slow the hash is - makes guessing very expensive

// Proposal 5.5: at least 10 characters with letters and numbers
function checkPasswordRules(password) {
  if (typeof password !== 'string') return 'Password is required.';
  if (password.length < 10) return 'Password must be at least 10 characters.';
  if (password.length > 128) return 'Password is too long.';
  if (!/[A-Za-z]/.test(password)) return 'Password must contain letters.';
  if (!/[0-9]/.test(password)) return 'Password must contain numbers.';
  return null;   // null = OK
}

async function hashPassword(password) {
  return bcrypt.hash(password, COST);
}

async function verifyPassword(password, hash) {
  return bcrypt.compare(password, hash);
}

// Used when the email does not exist, so the response takes the same time
// (an attacker cannot tell real emails from fake ones by timing).
const DUMMY_HASH = bcrypt.hashSync('dummy-password-0000', COST);

module.exports = { checkPasswordRules, hashPassword, verifyPassword, DUMMY_HASH };
