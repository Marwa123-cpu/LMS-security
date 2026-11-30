// ------------------------------------------------------------
// config.js - reads settings from .env and checks they are safe.
// If a secret is missing or too short, the server refuses to start
// (OWASP A02 Security Misconfiguration: no weak/default secrets).
// ------------------------------------------------------------
require('dotenv').config();
const path = require('path');

const ROOT = path.join(__dirname, '..');

function required(name, minLength = 1) {
  const value = process.env[name];
  if (!value || value.length < minLength) {
    console.error(`[config] ${name} is missing or shorter than ${minLength} characters. Check your .env file.`);
    process.exit(1);
  }
  return value;
}

const config = {
  port: Number(process.env.PORT) || 3000,
  jwtSecret: required('JWT_SECRET', 32),
  tokenLifetime: '30m',            // proposal 5.5: auto logout after 30 minutes of no activity
  // 'realtime' (Firebase Realtime Database), 'firestore' or 'local' (testing only)
  dbMode: ['local', 'realtime', 'firestore'].includes(process.env.DB_MODE) ? process.env.DB_MODE : 'realtime',
  // A relative path (e.g. firebase/key.json) is read from the project folder
  firebaseKeyPath: process.env.FIREBASE_SERVICE_ACCOUNT_PATH ? path.resolve(ROOT, process.env.FIREBASE_SERVICE_ACCOUNT_PATH) : '',
  firebaseDatabaseUrl: process.env.FIREBASE_DATABASE_URL,
  trustProxy: process.env.TRUST_PROXY === '1',

  // Folders (all OUTSIDE the public folder, so they can never be opened from the browser)
  dirs: {
    root: ROOT,
    public: path.join(ROOT, 'public'),
    sandbox: path.join(ROOT, 'sandbox'),   // uploaded files wait here until checked
    storage: path.join(ROOT, 'storage'),   // only SAFE files are moved here
    logs: path.join(ROOT, 'logs'),
    data: path.join(ROOT, 'data'),         // only used when DB_MODE=local
    backups: path.join(ROOT, 'backups'),
  },

  // Security limits (proposal 5.2 and 5.5)
  maxUploadBytes: 10 * 1024 * 1024,        // 10 MB per file
  maxFailedLogins: 5,                      // lock after 5 wrong passwords
  lockMinutes: 15,                         // locked for 15 minutes
  loginRateLimitPerMinute: 10,             // max failed login requests per minute per IP
};

module.exports = config;
