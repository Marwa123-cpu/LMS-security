// ------------------------------------------------------------
// seed.js - creates the first accounts.
//
//   node scripts/seed.js            -> first Admin + demo accounts, a demo course
//   node scripts/seed.js --admin    -> only the first Admin account
//
// No default passwords (OWASP A02): every password is RANDOM and is
// printed ONCE on the screen. Write them down, then change them after
// the first login.
// ------------------------------------------------------------
const crypto = require('crypto');
const db = require('../src/db');
const { ROLES } = require('../src/roles');
const { hashPassword } = require('../src/security/passwords');

// Random password: letters + numbers, 14 characters (meets the proposal rules)
function randomPassword() {
  const letters = crypto.randomBytes(12).toString('base64').replace(/[^A-Za-z]/g, '').slice(0, 8) || 'Safelearn';
  const numbers = String(crypto.randomInt(100000, 999999));
  return `${letters}${numbers}`;
}

async function makeUser(fullName, email, role) {
  const existing = await db.findOne('users', [['email', '==', email]]);
  if (existing) {
    console.log(`  - ${email} already exists, skipped`);
    return existing;
  }
  const password = randomPassword();
  const user = await db.create('users', {
    fullName, email, role,
    passwordHash: await hashPassword(password),
    isActive: true, failedLogins: 0, lockUntil: null, tokenVersion: 0,
    createdAt: new Date().toISOString(),
  });
  console.log(`  - ${role.padEnd(15)} ${email.padEnd(28)} password: ${password}`);
  return user;
}

(async () => {
  console.log(`Creating accounts in the ${db.mode} database...\n`);
  const admin = await makeUser('System Admin', 'admin@safelearn.edu', ROLES.ADMIN);

  if (!process.argv.includes('--admin')) {
    await makeUser('Sara Affairs', 'affairs@safelearn.edu', ROLES.AFFAIRS);
    const lecturer = await makeUser('Dr. Omar Hassan', 'lecturer@safelearn.edu', ROLES.LECTURER);
    const s1 = await makeUser('Ahmed Ali', 'ahmed.ali@safelearn.edu', ROLES.STUDENT);
    const s2 = await makeUser('Mona Samir', 'mona.samir@safelearn.edu', ROLES.STUDENT);

    if (!(await db.findOne('courses', [['code', '==', 'KH6000CMD']]))) {
      const course = await db.create('courses', {
        code: 'KH6000CMD', title: 'Security', department: 'Computing',
        lecturerIds: [lecturer.userId], studentIds: [s1.userId, s2.userId],
        createdAt: new Date().toISOString(),
      });
      await db.create('assignments', {
        courseId: course.courseId, title: 'Coursework 1', description: 'Build a secure login page',
        dueDate: new Date(Date.now() + 14 * 86400000).toISOString(), maxMark: 100,
        createdBy: lecturer.userId, createdAt: new Date().toISOString(),
      });
      await db.create('announcements', {
        courseId: null, title: 'Welcome to SafeLearn', body: 'The new LMS is now online.',
        postedBy: admin.userId, postedByName: 'System Admin', postedAt: new Date().toISOString(),
      });
      console.log('\n  - Demo course KH6000CMD created with 1 lecturer, 2 students and 1 assignment');
    }
  }
  console.log('\nDone. Save these passwords now - they are not shown again.');
  process.exit(0);
})().catch((err) => {
  console.error('Seed failed:', err.message);
  process.exit(1);
});
