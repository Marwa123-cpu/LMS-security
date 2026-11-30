// ------------------------------------------------------------
// backup.js - database backup (proposal 5.3 "Backups").
//
//   node scripts/backup.js                    -> export all collections to an
//                                                ENCRYPTED file in backups/
//   node scripts/backup.js --decrypt <file>   -> show what is inside a backup
//
// Encryption: AES-256-GCM with a key made from BACKUP_KEY (.env).
// Copy the backup file to a safe place (e.g. an encrypted USB drive).
// On the VM, run it every night with cron (see DEPLOYMENT.md).
// ------------------------------------------------------------
require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const key = process.env.BACKUP_KEY;
if (!key || key.length < 32) {
  console.error('BACKUP_KEY in .env is missing or shorter than 32 characters.');
  process.exit(1);
}
const aesKey = crypto.createHash('sha256').update(key).digest();   // 32-byte key

function encrypt(text) {
  const iv = crypto.randomBytes(12);
  // authTagLength fixed to 16 bytes (128-bit tag) on both sides (Semgrep finding gcm-no-tag-length)
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv, { authTagLength: 16 });
  const data = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]);            // [iv | tag | data]
}

function decrypt(buf) {
  // SECURITY (Semgrep gcm-no-tag-length): insist on the full 16-byte tag, so a shortened
  // (forged) tag can never be accepted, and refuse files that are too short to be real.
  if (buf.length < 28) throw new Error('Backup file is damaged or not a SafeLearn backup.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, buf.subarray(0, 12), { authTagLength: 16 });
  decipher.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8');
}

(async () => {
  if (process.argv[2] === '--decrypt') {
    const json = JSON.parse(decrypt(fs.readFileSync(process.argv[3])));
    for (const [name, docs] of Object.entries(json.collections)) console.log(`${name}: ${docs.length} documents`);
    console.log(`Created: ${json.createdAt}`);
    return;
  }

  const db = require('../src/db');
  const config = require('../src/config');
  const names = ['users', 'courses', 'materials', 'assignments', 'submissions', 'announcements', 'logs'];
  const collections = {};
  for (const n of names) collections[n] = await db.find(n);

  fs.mkdirSync(config.dirs.backups, { recursive: true, mode: 0o700 });
  const file = path.join(config.dirs.backups, `safelearn-backup-${new Date().toISOString().replace(/[:.]/g, '-')}.enc`);
  fs.writeFileSync(file, encrypt(JSON.stringify({ createdAt: new Date().toISOString(), collections })), { mode: 0o600 });
  console.log(`Encrypted backup saved: ${file}`);
  process.exit(0);
})().catch((err) => {
  console.error('Backup failed:', err.message);
  process.exit(1);
});