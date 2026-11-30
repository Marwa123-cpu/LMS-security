// ------------------------------------------------------------
// sandbox.js - safe file upload (proposal 5.2 "Safe file upload (sandbox)").
//
// 1. The uploaded file is saved into the isolated "sandbox" folder with a
//    random name and NO extension. This folder is outside the website,
//    only the app user can read it, and the file is never opened or run.
// 2. Inside the sandbox the file is checked:
//      - type   : extension is on the allow-list AND the real file content
//                 matches it (checks the "magic bytes" at the start)
//      - size   : not empty, not bigger than 10 MB
//      - content: no viruses (EICAR test signature), no programs, no scripts,
//                 no Office macros, no dangerous files inside ZIPs, no zip bombs
// 3. Only SAFE files are moved to the "storage" folder.
//    Harmful files are deleted and the event is logged.
// ------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const AdmZip = require('adm-zip');
const config = require('../config');
const { logEvent } = require('../logger');

fs.mkdirSync(config.dirs.sandbox, { recursive: true, mode: 0o700 });
fs.mkdirSync(config.dirs.storage, { recursive: true, mode: 0o700 });

// Allowed file types and the bytes each real file must start with
const ALLOWED = {
  '.pdf': [Buffer.from('%PDF-')],
  '.docx': [Buffer.from([0x50, 0x4b, 0x03, 0x04])],   // DOCX/PPTX/ZIP are all ZIP files: "PK.."
  '.pptx': [Buffer.from([0x50, 0x4b, 0x03, 0x04])],
  '.zip': [Buffer.from([0x50, 0x4b, 0x03, 0x04])],
  '.png': [Buffer.from([0x89, 0x50, 0x4e, 0x47])],
  '.jpg': [Buffer.from([0xff, 0xd8, 0xff])],
  '.jpeg': [Buffer.from([0xff, 0xd8, 0xff])],
  '.txt': null,                                         // text has no magic bytes; checked separately
};

const DANGEROUS_EXT = /\.(exe|dll|bat|cmd|com|scr|msi|ps1|vbs|vbe|js|jse|jar|sh|hta|wsf|lnk|php|py|html?)$/i;
const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

// ---------- multer: receive the file straight into the sandbox ----------
const upload = multer({
  storage: multer.diskStorage({
    destination: config.dirs.sandbox,
    filename: (req, file, cb) => cb(null, crypto.randomBytes(16).toString('hex')),  // random, no extension
  }),
  limits: { fileSize: config.maxUploadBytes, files: 1, fields: 10, fieldSize: 5000 },
});

// Receive ONE file (form field "file"). When the response is finished, anything
// still left in the sandbox (e.g. the request was refused) is deleted.
function receiveFile(req, res, next) {
  upload.single('file')(req, res, (err) => {
    res.on('finish', () => {
      if (req.file) fs.rmSync(req.file.path, { force: true });
    });
    next(err);
  });
}

// ---------- the checks ----------
function startsWith(buf, sig) {
  return buf.length >= sig.length && buf.subarray(0, sig.length).equals(sig);
}

function checkZip(buf, ext) {
  let zip;
  try {
    zip = new AdmZip(buf);
  } catch {
    return 'Damaged or fake ZIP/Office file.';
  }
  const entries = zip.getEntries();
  if (entries.length > 1000) return 'Too many files inside the archive.';
  let total = 0;
  for (const e of entries) {
    const name = e.entryName;
    total += e.header.size;                                       // uncompressed size
    if (name.includes('..') || name.startsWith('/') || name.includes('\\')) return 'Unsafe file path inside the archive.';
    if (DANGEROUS_EXT.test(name)) return `Dangerous file inside the archive (${path.basename(name)}).`;
    if (/vbaProject\.bin$/i.test(name)) return 'Office file contains macros.';
  }
  if (total > 100 * 1024 * 1024) return 'Archive expands too much (possible zip bomb).';
  const names = entries.map((e) => e.entryName);
  if (ext === '.docx' && !names.includes('word/document.xml')) return 'Not a real Word document.';
  if (ext === '.pptx' && !names.includes('ppt/presentation.xml')) return 'Not a real PowerPoint file.';
  return null;
}

/** Returns null if the file is safe, or the reason it is harmful. */
function inspect(filePath, originalName) {
  const ext = path.extname(originalName || '').toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(ALLOWED, ext)) return 'File type not allowed.';

  const stat = fs.statSync(filePath);
  if (stat.size === 0) return 'The file is empty.';
  if (stat.size > config.maxUploadBytes) return 'The file is too large.';

  const buf = fs.readFileSync(filePath);       // read as bytes only - never executed
  const text = buf.toString('latin1');

  // Content: virus test signature, programs, scripts
  if (text.includes(EICAR)) return 'Virus signature found (EICAR).';
  if (startsWith(buf, Buffer.from('MZ')) || startsWith(buf, Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) {
    return 'The file is a program (executable).';
  }

  // Type: real content must match the extension
  const signatures = ALLOWED[ext];
  if (signatures && !signatures.some((s) => startsWith(buf, s))) return 'File content does not match its type.';

  if (ext === '.txt') {
    if (buf.includes(0)) return 'Not a real text file.';
    if (/<script|<\?php|<iframe/i.test(text)) return 'Text file contains script code.';
  }
  if (ext === '.pdf' && /\/(JavaScript|JS|Launch|EmbeddedFile|OpenAction\s*<<[^>]*\/JS)\b/.test(text)) {
    return 'PDF contains scripts or embedded files.';
  }
  if (['.png', '.jpg', '.jpeg'].includes(ext) && /<script|<\?php/i.test(text)) {
    return 'Image contains hidden script code.';
  }
  if (['.docx', '.pptx', '.zip'].includes(ext)) return checkZip(buf, ext);
  return null;
}

/**
 * processUpload(req, kind)
 * Runs after multer. Checks the file in the sandbox.
 *  - safe     -> moved to storage, returns { ok: true, storedName, originalName }
 *  - harmful  -> deleted + logged, returns { ok: false, reason }
 */
async function processUpload(req, kind) {
  const file = req.file;
  if (!file) return { ok: false, reason: 'Please choose a file.' };

  const originalName = path.basename(String(file.originalname || 'file')).slice(0, 150);
  let reason;
  try {
    reason = inspect(file.path, originalName);
  } catch {
    reason = 'The file could not be checked.';
  }

  if (reason) {
    fs.rmSync(file.path, { force: true });                       // delete harmful file
    await logEvent({ action: 'HARMFUL_FILE', req, result: 'denied', details: { kind, fileName: originalName, reason } });
    return { ok: false, reason };
  }

  const ext = path.extname(originalName).toLowerCase();
  const storedName = crypto.randomBytes(16).toString('hex') + ext;
  fs.renameSync(file.path, path.join(config.dirs.storage, storedName));   // sandbox -> storage
  fs.chmodSync(path.join(config.dirs.storage, storedName), 0o600);
  await logEvent({ action: 'FILE_UPLOADED', req, details: { kind, fileName: originalName } });
  return { ok: true, storedName, originalName };
}

// Make sure a stored name is just a file name (blocks "../../etc/passwd")
function storagePath(storedName) {
  const safe = path.basename(String(storedName || ''));
  return path.join(config.dirs.storage, safe);
}

module.exports = { receiveFile, processUpload, storagePath, inspect };
