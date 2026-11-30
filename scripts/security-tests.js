// ------------------------------------------------------------
// security-tests.js - attacks SafeLearn on purpose to PROVE the
// security measures from the proposal work (evidence for the report).
//
// How to run (the server must be running in another terminal):
//   npm start
//   npm run test:security
//
// It creates temporary test accounts, runs the attacks, prints a
// PASS/FAIL table, saves it to test-results.md, then deletes the
// temporary accounts. The logs it creates are kept as evidence.
// ------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const AdmZip = require('adm-zip');
const db = require('../src/db');
const { ROLES } = require('../src/roles');
const { hashPassword } = require('../src/security/passwords');
const { storagePath } = require('../src/security/sandbox');

const BASE = process.env.BASE_URL || 'http://127.0.0.1:3000';
const PASSWORD = `TestPass${crypto.randomInt(10000, 99999)}`;
const TAG = crypto.randomBytes(3).toString('hex');
const results = [];
const created = { users: [], courses: [], assignments: [], announcements: [] };

// ---------- helpers ----------
async function call(url, { method = 'POST', token, json, form, raw } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  let body;
  if (json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(json); }
  if (raw !== undefined) { headers['Content-Type'] = 'application/json'; body = raw; }
  if (form) body = form;
  let res;
  try {
    res = await fetch(BASE + url, { method, headers, body: method === 'GET' ? undefined : body });
  } catch (err) {
    return { status: 0, data: { error: `connection closed (${err.cause ? err.cause.code : err.message})` }, headers: new Headers() };
  }
  const text = await res.text();
  let data = {};
  try { data = JSON.parse(text); } catch { data = { text }; }
  return { status: res.status, data, headers: res.headers };
}

function record(section, name, expected, actual, pass) {
  results.push({ section, name, expected, actual, pass });
  console.log(`${pass ? 'PASS' : 'FAIL'}  [${section}] ${name}  (expected: ${expected}; got: ${actual})`);
}

async function expectStatus(section, name, expected, promise) {
  const r = await promise;
  record(section, name, `HTTP ${expected}`, `HTTP ${r.status} ${r.data.error || r.data.message || ''}`.trim(), r.status === expected);
  return r;
}

function fileForm(fields, fileName, content) {
  const form = new FormData();
  for (const [k, v] of Object.entries(fields)) form.append(k, v);
  form.append('file', new Blob([content]), fileName);
  return form;
}

async function makeUser(label, role) {
  const u = await db.create('users', {
    fullName: `Test ${label} ${TAG}`, email: `test.${label}.${TAG}@safelearn.test`.toLowerCase(), role,
    passwordHash: await hashPassword(PASSWORD),
    isActive: true, failedLogins: 0, lockUntil: null, tokenVersion: 0, createdAt: new Date().toISOString(),
  });
  created.users.push(u.userId);
  return u;
}

async function login(user) {
  const r = await call('/api/auth/login', { json: { email: user.email, password: PASSWORD } });
  if (r.status !== 200) throw new Error(`Could not log in test user ${user.email}: ${r.status}`);
  return r.data.token;
}

// ---------- the tests ----------
(async () => {
  console.log(`SafeLearn security tests against ${BASE}\n`);

  // Setup: users, one course, one assignment
  const admin = await makeUser('admin', ROLES.ADMIN);
  const affairs = await makeUser('affairs', ROLES.AFFAIRS);
  const lecturer = await makeUser('lecturer', ROLES.LECTURER);
  const otherLecturer = await makeUser('lecturer2', ROLES.LECTURER);
  const studentA = await makeUser('studentA', ROLES.STUDENT);
  const studentB = await makeUser('studentB', ROLES.STUDENT);
  const victim = await makeUser('victim', ROLES.STUDENT);
  const outsider = await makeUser('outsider', ROLES.STUDENT);
  const course = await db.create('courses', {
    code: `TEST${TAG}`.toUpperCase(), title: 'Test course', department: 'Test',
    lecturerIds: [lecturer.userId], studentIds: [studentA.userId, studentB.userId], createdAt: new Date().toISOString(),
  });
  created.courses.push(course.courseId);
  const assignment = await db.create('assignments', {
    courseId: course.courseId, title: 'Test assignment', description: '', maxMark: 100,
    dueDate: new Date(Date.now() + 86400000).toISOString(), createdBy: lecturer.userId, createdAt: new Date().toISOString(),
  });
  created.assignments.push(assignment.assignmentId);

  // Log everyone in FIRST (the rate-limit test at the end blocks logins for 1 minute)
  const T = {};
  for (const [k, u] of Object.entries({ admin, affairs, lecturer, otherLecturer, studentA, studentB, outsider })) T[k] = await login(u);

  // ===== 1. POST requests only (proposal 5.1) =====
  await expectStatus('POST only', 'GET request to the API is refused', 405, call('/api/auth/me', { method: 'GET', token: T.studentA }));
  await expectStatus('POST only', 'PUT request to the API is refused', 405, call('/api/auth/me', { method: 'PUT', token: T.studentA, json: {} }));

  // ===== 2. Login token checks (proposal 5.2) =====
  await expectStatus('Token', 'Request without a token is refused', 401, call('/api/student/courses/list'));
  const [h, p, s] = T.studentA.split('.');
  const fakePayload = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url')), role: 'Admin' })).toString('base64url');
  await expectStatus('Token', 'Tampered token (role changed to Admin) is refused', 401, call('/api/admin/users/list', { token: `${h}.${fakePayload}.${s}` }));
  const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  await expectStatus('Token', 'Unsigned token ("alg: none") is refused', 401, call('/api/auth/me', { token: `${noneHeader}.${p}.` }));
  const me = await call('/api/auth/me', { token: T.studentA });
  record('Token', 'Server renews the 30-minute session (X-New-Token header)', 'header present', me.headers.get('x-new-token') ? 'header present' : 'missing', Boolean(me.headers.get('x-new-token')));

  // ===== 3. Role checks - RBAC (proposal section 2, OWASP A01) =====
  await expectStatus('RBAC', 'Student cannot open Admin user list', 403, call('/api/admin/users/list', { token: T.studentA }));
  await expectStatus('RBAC', 'Student Affairs cannot create Admin accounts', 403, call('/api/admin/users/create', { token: T.affairs, json: { fullName: 'x', email: 'x@x.com', role: 'Admin', password: 'Abcdefgh12345' } }));
  await expectStatus('RBAC', 'Admin cannot change grades', 403, call('/api/lecturer/grade', { token: T.admin, json: { submissionId: 'x', mark: 100, feedback: '', publish: true } }));
  await expectStatus('RBAC', 'Lecturer cannot open a course they do not teach', 403, call('/api/lecturer/assignments/list', { token: T.otherLecturer, json: { courseId: course.courseId } }));
  await expectStatus('RBAC', 'Student cannot see materials of a course they are not enrolled in', 403, call('/api/student/materials/list', { token: T.outsider, json: { courseId: course.courseId } }));

  // ===== 4. Safe file upload - sandbox (proposal 5.2) =====
  const submit = (token, name, content) => call('/api/student/submit', { token, form: fileForm({ assignmentId: assignment.assignmentId }, name, content) });
  await expectStatus('Sandbox', 'Program renamed to .pdf (MZ header) is rejected', 400, submit(T.studentA, 'homework.pdf', Buffer.concat([Buffer.from('MZ'), crypto.randomBytes(200)])));
  await expectStatus('Sandbox', 'EICAR virus test file is rejected', 400, submit(T.studentA, 'notes.txt', 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'));
  await expectStatus('Sandbox', 'PDF with hidden JavaScript is rejected', 400, submit(T.studentA, 'report.pdf', '%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%EOF'));
  const macroDoc = new AdmZip();
  macroDoc.addFile('word/document.xml', Buffer.from('<w:document/>'));
  macroDoc.addFile('word/vbaProject.bin', Buffer.from('macro'));
  await expectStatus('Sandbox', 'Word file with macros is rejected', 400, submit(T.studentA, 'essay.docx', macroDoc.toBuffer()));
  const evilZip = new AdmZip();
  evilZip.addFile('readme.txt', Buffer.from('hello'));
  evilZip.addFile('run-me.exe', Buffer.from('MZ....'));
  await expectStatus('Sandbox', 'ZIP containing an .exe is rejected', 400, submit(T.studentA, 'project.zip', evilZip.toBuffer()));
  await expectStatus('Sandbox', 'Fake image containing PHP code is rejected', 400, submit(T.studentA, 'photo.jpg', '<?php system($_GET["c"]); ?>'));
  await expectStatus('Sandbox', 'Not-allowed file type (.html) is rejected', 400, submit(T.studentA, 'page.html', '<h1>hi</h1>'));
  await expectStatus('Sandbox', 'File bigger than 10 MB is rejected', 400, submit(T.studentA, 'big.pdf', Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(11 * 1024 * 1024, 32)])));
  const leftovers = fs.readdirSync(path.join(__dirname, '..', 'sandbox')).length;
  record('Sandbox', 'Rejected files are deleted from the sandbox', '0 files left', `${leftovers} files left`, leftovers === 0);
  await expectStatus('Sandbox', 'Clean PDF is accepted', 200, submit(T.studentA, 'my-coursework.pdf', '%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF'));

  // ===== 5. IDOR - another student's file (OWASP A01) =====
  const subA = await db.findOne('submissions', [['studentId', '==', studentA.userId]]);
  await expectStatus('RBAC', "Student B cannot download Student A's submission (IDOR)", 403, call('/api/common/files/download', { token: T.studentB, json: { kind: 'submission', id: subA ? subA.submissionId : 'none' } }));
  await expectStatus('RBAC', 'Student A can download their own submission', 200, call('/api/common/files/download', { token: T.studentA, json: { kind: 'submission', id: subA ? subA.submissionId : 'none' } }));
  await call('/api/lecturer/grade', { token: T.lecturer, json: { submissionId: subA.submissionId, mark: 70, feedback: 'draft', publish: false } });
  const gradesB = await call('/api/student/grades/list', { token: T.studentB });
  record('RBAC', "Student B's grade list does not include Student A's grade", '0 rows', `${gradesB.data.length} rows`, Array.isArray(gradesB.data) && gradesB.data.length === 0);
  const gradesA = await call('/api/student/grades/list', { token: T.studentA });
  record('RBAC', 'Draft grade is hidden from the student until published', 'Not published yet', gradesA.data[0] && gradesA.data[0].mark, gradesA.data[0] && gradesA.data[0].mark === 'Not published yet');

  // ===== 6. Injection and input validation (OWASP A05) =====
  await expectStatus('Injection', 'NoSQL injection in login ({"$ne": null} as email) is refused', 400, call('/api/auth/login', { json: { email: { $ne: null }, password: PASSWORD } }));
  await expectStatus('Injection', 'Object instead of text in an ID field is refused', 400, call('/api/student/materials/list', { token: T.studentA, json: { courseId: { $gt: '' } } }));
  await expectStatus('Injection', 'Path traversal ID ("../../etc/passwd") is refused', 400, call('/api/common/files/download', { token: T.studentA, json: { kind: 'material', id: '../../etc/passwd' } }));
  const xss = '<script>alert("XSS")</script>';
  await call('/api/lecturer/announcements/create', { token: T.lecturer, json: { courseId: course.courseId, title: 'XSS test', body: xss } });
  const ann = await call('/api/common/announcements/list', { token: T.studentA });
  const stored = (ann.data.find((a) => a.title === 'XSS test') || {}).body;
  record('Injection', 'XSS text is returned as plain text (browser shows it with textContent, it never runs)', 'returned unchanged as text', stored === xss ? 'returned unchanged as text' : String(stored), stored === xss);
  const badJson = await call('/api/auth/login', { raw: '{"email": "a@a.com", "password": ' });
  record('Errors', 'Broken request gives a general error (no technical details)', 'HTTP 400 "Invalid request."', `HTTP ${badJson.status} "${badJson.data.error}"`, badJson.status === 400 && badJson.data.error === 'Invalid request.' && !JSON.stringify(badJson.data).includes('at '));

  // ===== 7. Password rules (proposal 5.5) =====
  await expectStatus('Passwords', 'Password shorter than 10 characters is refused', 400, call('/api/admin/users/create', { token: T.admin, json: { fullName: 'Weak One', email: `weak1.${TAG}@safelearn.test`, role: 'Student', password: 'abc123' } }));
  await expectStatus('Passwords', 'Password without numbers is refused', 400, call('/api/admin/users/create', { token: T.admin, json: { fullName: 'Weak Two', email: `weak2.${TAG}@safelearn.test`, role: 'Student', password: 'onlylettershere' } }));
  const stu = await db.get('users', studentA.userId);
  record('Passwords', 'Password is stored as a bcrypt hash, not plain text', 'starts with $2', stu.passwordHash.slice(0, 4), stu.passwordHash.startsWith('$2') && !stu.passwordHash.includes(PASSWORD));

  // ===== 8. Security headers (helmet) =====
  const page = await fetch(`${BASE}/index.html`);
  const hdr = (n) => page.headers.get(n);
  record('Headers', 'Content-Security-Policy header is set', 'present', hdr('content-security-policy') ? 'present' : 'missing', Boolean(hdr('content-security-policy')));
  record('Headers', 'X-Content-Type-Options: nosniff', 'nosniff', String(hdr('x-content-type-options')), hdr('x-content-type-options') === 'nosniff');
  record('Headers', 'Strict-Transport-Security (HTTPS only) header is set', 'present', hdr('strict-transport-security') ? 'present' : 'missing', Boolean(hdr('strict-transport-security')));
  record('Headers', 'X-Powered-By header is hidden', 'absent', hdr('x-powered-by') ? 'present' : 'absent', !hdr('x-powered-by'));
  const csp = hdr('content-security-policy') || '';
  record('Headers', 'CSP has no wildcard font source (ZAP finding fixed)', "font-src 'self'", (csp.match(/font-src[^;]*/) || ['missing'])[0], /font-src 'self'(;|$)/.test(csp));
  const apiRes = await call('/api/auth/me', { token: T.studentA });
  record('Headers', 'API answers are never cached (Cache-Control: no-store)', 'no-store', String(apiRes.headers.get('cache-control')), apiRes.headers.get('cache-control') === 'no-store');

  // ===== 9. Logout cancels the token =====
  const tokenBefore = T.studentB;
  await call('/api/auth/logout', { token: tokenBefore });
  await expectStatus('Token', 'Old token cannot be used after logout', 401, call('/api/auth/me', { token: tokenBefore }));

  // ===== 10. Account lock after 5 wrong passwords (proposal 5.5) =====
  for (let i = 0; i < 5; i++) await call('/api/auth/login', { json: { email: victim.email, password: 'WrongPassword999' } });
  const locked = await call('/api/auth/login', { json: { email: victim.email, password: PASSWORD } });
  record('Lock', 'After 5 wrong passwords even the CORRECT password is refused', 'HTTP 401 locked', `HTTP ${locked.status} ${locked.data.error}`, locked.status === 401 && /locked/i.test(locked.data.error || ''));

  // ===== 11. Logging (proposal 5.6) =====
  const logs = await db.find('logs');
  const actions = new Set(logs.map((l) => l.action));
  for (const a of ['LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCESS_DENIED', 'HARMFUL_FILE', 'GRADE_CHANGED', 'LOGOUT']) {
    record('Logging', `"${a}" events are logged`, 'logged', actions.has(a) ? 'logged' : 'missing', actions.has(a));
  }
  const logText = JSON.stringify(logs) + fs.readFileSync(path.join(__dirname, '..', 'logs', 'security.log'), 'utf8');
  record('Logging', 'Passwords and tokens never appear in the logs', 'not found', logText.includes(PASSWORD) || logText.includes(T.studentA) ? 'FOUND' : 'not found', !logText.includes(PASSWORD) && !logText.includes(T.studentA));

  // ===== 12. Regulations: privacy consent and right to erasure (GDPR / PDPL) =====
  await expectStatus('Privacy', 'Sign-up WITHOUT accepting the privacy notice is refused', 400, call('/api/auth/signup', { json: {
    fullName: 'No Consent', email: `noconsent.${TAG}@safelearn.test`, password: PASSWORD, confirmPassword: PASSWORD, role: 'Student', acceptPrivacy: false } }));
  const erase = await makeUser('erase', ROLES.STUDENT);
  await expectStatus('Privacy', 'Student cannot delete accounts', 403, call('/api/admin/users/delete', { token: T.studentA, json: { userId: erase.userId, confirmEmail: erase.email } }));
  await expectStatus('Privacy', 'Delete is refused if the typed email does not match', 400, call('/api/admin/users/delete', { token: T.admin, json: { userId: erase.userId, confirmEmail: 'wrong@safelearn.test' } }));
  await expectStatus('Privacy', 'Admin can delete an account permanently (right to erasure)', 200, call('/api/admin/users/delete', { token: T.admin, json: { userId: erase.userId, confirmEmail: erase.email } }));
  const gone = await db.get('users', erase.userId);
  record('Privacy', 'Deleted account no longer exists in the database', 'not found', gone ? 'still there' : 'not found', !gone);

  // ===== 13. Code review fixes (T-09, T-10) =====
  const guesser = await makeUser('guesser', ROLES.STUDENT);
  const gToken = await login(guesser);
  for (let i = 0; i < 4; i++) await call('/api/auth/change-password', { token: gToken, json: { currentPassword: 'WrongPassword999', newPassword: 'NewPassword12345' } });
  const fifth = await call('/api/auth/change-password', { token: gToken, json: { currentPassword: 'WrongPassword999', newPassword: 'NewPassword12345' } });
  const after = await call('/api/auth/me', { token: gToken });
  record('Lock', 'Change-password: 5 wrong current passwords lock the account and end the session', 'HTTP 401 locked, then 401',
    `HTTP ${fifth.status}, then ${after.status}`, fifth.status === 401 && after.status === 401);
  const ghost = `ghost.${TAG}@safelearn.test`;
  await call('/api/auth/login', { json: { email: ghost, password: 'WrongPassword999' } });
  const logText2 = JSON.stringify(await db.find('logs')) + fs.readFileSync(path.join(__dirname, '..', 'logs', 'security.log'), 'utf8');
  record('Logging', 'Unknown email typed at login is not stored in the logs (only a hash)', 'not found', logText2.includes(ghost) ? 'FOUND' : 'not found', !logText2.includes(ghost));

  // ===== 14. Rate limiting (LAST: it blocks logins from this IP for 1 minute) =====
  let limited = null;
  for (let i = 0; i < 15 && !limited; i++) {
    const r = await call('/api/auth/login', { json: { email: `nobody${i}@safelearn.test`, password: 'WrongPassword999' } });
    if (r.status === 429) limited = i + 1;
  }
  record('Rate limit', 'Too many failed logins in one minute are blocked (HTTP 429)', 'HTTP 429', limited ? `HTTP 429 after ${limited} more tries` : 'never blocked', Boolean(limited));

  await cleanup();
  report();
})().catch(async (err) => {
  console.error('\nTest run stopped:', err.message);
  await cleanup().catch(() => {});
  process.exit(1);
});

// ---------- cleanup + save results ----------
async function cleanup() {
  for (const col of ['submissions', 'materials']) {
    for (const d of await db.find(col, [['courseId', '==', created.courses[0] || 'none']])) {
      fs.rmSync(storagePath(d.fileName), { force: true });
      await db.remove(col, d[col === 'submissions' ? 'submissionId' : 'materialId']);
    }
  }
  for (const a of await db.find('announcements', [['courseId', '==', created.courses[0] || 'none']])) await db.remove('announcements', a.announcementId);
  for (const id of created.assignments) await db.remove('assignments', id);
  for (const id of created.courses) await db.remove('courses', id);
  for (const id of created.users) await db.remove('users', id);
}

function report() {
  const passed = results.filter((r) => r.pass).length;
  const lines = [
    '# SafeLearn security test results',
    '',
    `Run on ${new Date().toISOString()} against ${BASE} (database: ${db.mode})`,
    '',
    `**${passed} of ${results.length} tests passed**`,
    '',
    '| # | Area | Test | Expected | Result | Pass |',
    '|---|---|---|---|---|---|',
    ...results.map((r, i) => `| ${i + 1} | ${r.section} | ${r.name} | ${r.expected} | ${String(r.actual).replace(/\|/g, '/')} | ${r.pass ? 'PASS' : 'FAIL'} |`),
  ];
  fs.writeFileSync(path.join(__dirname, '..', 'test-results.md'), lines.join('\n') + '\n');
  fs.writeFileSync(path.join(__dirname, '..', 'test-results.json'), JSON.stringify(results, null, 2));
  console.log(`\n${passed} of ${results.length} tests passed. Saved to test-results.md`);
  process.exit(passed === results.length ? 0 : 1);
}