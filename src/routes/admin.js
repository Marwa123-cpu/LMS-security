// ------------------------------------------------------------
// routes/admin.js - Admin role (proposal section 2).
// CAN: create/disable accounts, assign roles, reset passwords,
//      create courses, view logs.
// CANNOT: change grades or submissions (there are simply no such routes here).
// ------------------------------------------------------------
const express = require('express');
const { body } = require('express-validator');
const db = require('../db');
const { ROLES, ALL_ROLES } = require('../roles');
const { requireLogin, requireRole } = require('../middleware/auth');
const { checkInput, wrap, publicUser } = require('../middleware/common');
const { hashPassword, checkPasswordRules } = require('../security/passwords');
const { storagePath } = require('../security/sandbox');
const fs = require('fs');
const { logEvent } = require('../logger');

const router = express.Router();
router.use(requireLogin, requireRole(ROLES.ADMIN));     // every route below: Admin only

const id = (name) => body(name).isString().bail().trim().isLength({ min: 1, max: 64 }).matches(/^[A-Za-z0-9_-]+$/);
const lower = (v) => (typeof v === 'string' ? v.toLowerCase() : v);

// ---------- USERS ----------
router.post('/users/list', wrap(async (req, res) => {
  const users = await db.find('users');
  res.json(users.map(publicUser).sort((a, b) => a.fullName.localeCompare(b.fullName)));
}));

router.post(
  '/users/create',
  body('fullName').isString().bail().trim().isLength({ min: 2, max: 80 }),
  body('email').isString().bail().trim().isLength({ max: 100 }).isEmail().customSanitizer(lower),
  body('role').isIn(ALL_ROLES),
  body('password').isString().isLength({ max: 128 }),
  checkInput,
  wrap(async (req, res) => {
    const { fullName, email, role, password } = req.body;
    const problem = checkPasswordRules(password);
    if (problem) return res.status(400).json({ error: problem });
    if (await db.findOne('users', [['email', '==', email]])) {
      return res.status(400).json({ error: 'This email is already used.' });
    }
    const user = await db.create('users', {
      fullName, email, role,
      passwordHash: await hashPassword(password),
      isActive: true, failedLogins: 0, lockUntil: null, tokenVersion: 0,
      createdAt: new Date().toISOString(),
    });
    await logEvent({ action: 'USER_CREATED', req, details: { newUserId: user.userId, role } });
    res.json({ message: 'User created.', user: publicUser(user) });
  })
);

router.post(
  '/users/set-active',
  id('userId'),
  body('isActive').custom((v) => typeof v === 'boolean'),
  checkInput,
  wrap(async (req, res) => {
    const { userId, isActive } = req.body;
    if (userId === req.user.userId) return res.status(400).json({ error: 'You cannot disable your own account.' });
    const user = await db.get('users', userId);
    if (!user) return res.status(404).json({ error: 'User not found.' });
    // Enabling a pending sign-up = APPROVING it
    await db.update('users', userId, { isActive, pendingApproval: false, tokenVersion: (user.tokenVersion || 0) + 1 });
    const action = isActive ? (user.pendingApproval ? 'USER_APPROVED' : 'USER_ENABLED') : 'USER_DISABLED';
    await logEvent({ action, req, details: { targetUserId: userId, role: user.role } });
    res.json({ message: isActive ? (user.pendingApproval ? 'Account approved.' : 'Account enabled.') : 'Account disabled.' });
  })
);

router.post(
  '/users/set-role',
  id('userId'),
  body('role').isIn(ALL_ROLES),
  checkInput,
  wrap(async (req, res) => {
    const { userId, role } = req.body;
    if (userId === req.user.userId) return res.status(400).json({ error: 'You cannot change your own role.' });
    const user = await db.get('users', userId);
    if (!user) return res.status(404).json({ error: 'User not found.' });
    await db.update('users', userId, { role, tokenVersion: (user.tokenVersion || 0) + 1 });
    await logEvent({ action: 'ROLE_CHANGED', req, details: { targetUserId: userId, from: user.role, to: role } });
    res.json({ message: 'Role changed.' });
  })
);

router.post(
  '/users/reset-password',
  id('userId'),
  body('newPassword').isString().isLength({ max: 128 }),
  checkInput,
  wrap(async (req, res) => {
    const { userId, newPassword } = req.body;
    const problem = checkPasswordRules(newPassword);
    if (problem) return res.status(400).json({ error: problem });
    const user = await db.get('users', userId);
    if (!user) return res.status(404).json({ error: 'User not found.' });
    await db.update('users', userId, {
      passwordHash: await hashPassword(newPassword),
      failedLogins: 0, lockUntil: null,
      tokenVersion: (user.tokenVersion || 0) + 1,
    });
    await logEvent({ action: 'PASSWORD_RESET_BY_ADMIN', req, details: { targetUserId: userId } });
    res.json({ message: 'Password reset and account unlocked.' });
  })
);

router.post('/users/unlock', id('userId'), checkInput, wrap(async (req, res) => {
  const user = await db.get('users', req.body.userId);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  await db.update('users', user.userId, { failedLogins: 0, lockUntil: null });
  await logEvent({ action: 'USER_UNLOCKED', req, details: { targetUserId: user.userId } });
  res.json({ message: 'Account unlocked.' });
}));

// ---------- DELETE USER (GDPR Article 17 "right to erasure", Egypt PDPL) ----------
// When a person asks the university to delete their data, the Admin can delete
// the account PERMANENTLY: the account, the person's submissions and their files,
// and the person is removed from every course.
// SECURITY:
//  - Admin only (router.use above) and the Admin cannot delete their own account.
//  - The Admin must type the user's email to confirm (stops deleting by mistake).
//  - The deletion itself is logged with the user ID only (no name or email kept),
//    because security logs are allowed to stay for legal reasons (GDPR Article 17(3)).
router.post(
  '/users/delete',
  id('userId'),
  body('confirmEmail').isString().bail().trim().isLength({ max: 100 }).customSanitizer(lower),
  checkInput,
  wrap(async (req, res) => {
    const { userId, confirmEmail } = req.body;
    if (userId === req.user.userId) return res.status(400).json({ error: 'You cannot delete your own account.' });
    const user = await db.get('users', userId);
    if (!user) return res.status(404).json({ error: 'User not found.' });
    if (confirmEmail !== user.email) return res.status(400).json({ error: 'The email you typed does not match. Nothing was deleted.' });

    // 1. The person's submissions and their stored files
    const subs = await db.find('submissions', [['studentId', '==', userId]]);
    for (const s of subs) {
      fs.rmSync(storagePath(s.fileName), { force: true });
      await db.remove('submissions', s.submissionId);
    }
    // 2. Remove the person from every course (as student or lecturer)
    for (const c of await db.find('courses')) {
      const studentIds = (c.studentIds || []).filter((x) => x !== userId);
      const lecturerIds = (c.lecturerIds || []).filter((x) => x !== userId);
      if (studentIds.length !== (c.studentIds || []).length || lecturerIds.length !== (c.lecturerIds || []).length) {
        await db.update('courses', c.courseId, { studentIds, lecturerIds });
      }
    }
    // 3. Announcements stay (other students need them) but without the person's name
    for (const a of (await db.find('announcements')).filter((x) => x.postedBy === userId)) {
      await db.update('announcements', a.announcementId, { postedByName: 'Former staff member' });
    }
    // 4. The account itself (name, email, password hash)
    await db.remove('users', userId);

    await logEvent({ action: 'USER_DELETED', req, details: { targetUserId: userId, role: user.role, submissionsDeleted: subs.length } });
    res.json({ message: `Account deleted permanently, with ${subs.length} submission(s) and their files.` });
  })
);

// ---------- COURSES ----------
router.post('/courses/list', wrap(async (req, res) => {
  const [courses, users] = await Promise.all([db.find('courses'), db.find('users', [['role', '==', ROLES.LECTURER]])]);
  const names = Object.fromEntries(users.map((u) => [u.userId, u.fullName]));
  res.json(courses.map((c) => ({
    courseId: c.courseId, code: c.code, title: c.title, department: c.department,
    lecturers: (c.lecturerIds || []).map((x) => names[x] || 'Unknown'),
    students: (c.studentIds || []).length,
  })));
}));

router.post(
  '/courses/create',
  body('code').isString().bail().trim().isLength({ min: 2, max: 20 }).matches(/^[A-Za-z0-9-]+$/),
  body('title').isString().bail().trim().isLength({ min: 2, max: 100 }),
  body('department').isString().bail().trim().isLength({ min: 2, max: 60 }),
  checkInput,
  wrap(async (req, res) => {
    const code = req.body.code.toUpperCase();
    if (await db.findOne('courses', [['code', '==', code]])) return res.status(400).json({ error: 'This course code already exists.' });
    const course = await db.create('courses', {
      code, title: req.body.title, department: req.body.department,
      lecturerIds: [], studentIds: [], createdAt: new Date().toISOString(),
    });
    await logEvent({ action: 'COURSE_CREATED', req, details: { courseId: course.courseId, code } });
    res.json({ message: 'Course created.', courseId: course.courseId });
  })
);

router.post('/courses/assign-lecturer', id('courseId'), id('lecturerId'), checkInput, wrap(async (req, res) => {
  const [course, lecturer] = await Promise.all([db.get('courses', req.body.courseId), db.get('users', req.body.lecturerId)]);
  if (!course || !lecturer || lecturer.role !== ROLES.LECTURER) return res.status(400).json({ error: 'Course or lecturer not found.' });
  const lecturerIds = [...new Set([...(course.lecturerIds || []), lecturer.userId])];
  await db.update('courses', course.courseId, { lecturerIds });
  await logEvent({ action: 'LECTURER_ASSIGNED', req, details: { courseId: course.courseId, lecturerId: lecturer.userId } });
  res.json({ message: 'Lecturer assigned to the course.' });
}));

// ---------- LOGS (only Admin can read them - proposal 5.6) ----------
router.post('/logs/list', wrap(async (req, res) => {
  const logs = await db.find('logs', [], { orderBy: 'createdAt', desc: true, limit: 200 });
  res.json(logs);
}));

module.exports = router;
