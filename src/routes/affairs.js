// ------------------------------------------------------------
// routes/affairs.js - Student Affairs role (proposal section 2).
// CAN: add students, enrol them in courses, view students' grades
//      and reports, post (university-wide) announcements.
// CANNOT: change grades or course content (no such routes here).
// ------------------------------------------------------------
const express = require('express');
const { body } = require('express-validator');
const db = require('../db');
const { ROLES } = require('../roles');
const { requireLogin, requireRole } = require('../middleware/auth');
const { checkInput, wrap, publicUser } = require('../middleware/common');
const { hashPassword, checkPasswordRules } = require('../security/passwords');
const { logEvent } = require('../logger');

const router = express.Router();
router.use(requireLogin, requireRole(ROLES.AFFAIRS));

const id = (name) => body(name).isString().bail().trim().isLength({ min: 1, max: 64 }).matches(/^[A-Za-z0-9_-]+$/);
const lower = (v) => (typeof v === 'string' ? v.toLowerCase() : v);

router.post('/students/list', wrap(async (req, res) => {
  const students = await db.find('users', [['role', '==', ROLES.STUDENT]]);
  res.json(students.map(publicUser).sort((a, b) => a.fullName.localeCompare(b.fullName)));
}));

// Student Affairs can ONLY create Student accounts (the role is fixed by the server)
router.post(
  '/students/create',
  body('fullName').isString().bail().trim().isLength({ min: 2, max: 80 }),
  body('email').isString().bail().trim().isLength({ max: 100 }).isEmail().customSanitizer(lower),
  body('password').isString().isLength({ max: 128 }),
  checkInput,
  wrap(async (req, res) => {
    const { fullName, email, password } = req.body;
    const problem = checkPasswordRules(password);
    if (problem) return res.status(400).json({ error: problem });
    if (await db.findOne('users', [['email', '==', email]])) return res.status(400).json({ error: 'This email is already used.' });
    const user = await db.create('users', {
      fullName, email, role: ROLES.STUDENT,
      passwordHash: await hashPassword(password),
      isActive: true, failedLogins: 0, lockUntil: null, tokenVersion: 0,
      createdAt: new Date().toISOString(),
    });
    await logEvent({ action: 'STUDENT_CREATED', req, details: { newUserId: user.userId } });
    res.json({ message: 'Student added.', user: publicUser(user) });
  })
);

router.post('/courses/list', wrap(async (req, res) => {
  const courses = await db.find('courses');
  res.json(courses.map((c) => ({
    courseId: c.courseId, code: c.code, title: c.title, department: c.department,
    students: (c.studentIds || []).length,
  })));
}));

router.post('/enrol', id('courseId'), id('studentId'), checkInput, wrap(async (req, res) => {
  const [course, student] = await Promise.all([db.get('courses', req.body.courseId), db.get('users', req.body.studentId)]);
  if (!course || !student || student.role !== ROLES.STUDENT) return res.status(400).json({ error: 'Course or student not found.' });
  if ((course.studentIds || []).includes(student.userId)) return res.status(400).json({ error: 'Student is already enrolled.' });
  await db.update('courses', course.courseId, { studentIds: [...(course.studentIds || []), student.userId] });
  await logEvent({ action: 'STUDENT_ENROLLED', req, details: { courseId: course.courseId, studentId: student.userId } });
  res.json({ message: 'Student enrolled.' });
}));

// Grades report for one course (read-only)
router.post('/grades/report', id('courseId'), checkInput, wrap(async (req, res) => {
  const course = await db.get('courses', req.body.courseId);
  if (!course) return res.status(404).json({ error: 'Course not found.' });
  const assignments = await db.find('assignments', [['courseId', '==', course.courseId]]);
  const users = await db.find('users', [['role', '==', ROLES.STUDENT]]);
  const names = Object.fromEntries(users.map((u) => [u.userId, u.fullName]));
  const rows = [];
  for (const a of assignments) {
    const subs = await db.find('submissions', [['assignmentId', '==', a.assignmentId]]);
    for (const s of subs) {
      rows.push({
        assignment: a.title, student: names[s.studentId] || 'Unknown',
        mark: s.gradeStatus === 'published' ? `${s.mark} / ${a.maxMark}` : 'Not published',
        submittedAt: s.submittedAt,
      });
    }
  }
  await logEvent({ action: 'GRADES_REPORT_VIEWED', req, details: { courseId: course.courseId } });
  res.json({ course: `${course.code} - ${course.title}`, students: (course.studentIds || []).length, rows });
}));

router.post(
  '/announcements/create',
  body('title').isString().bail().trim().isLength({ min: 2, max: 100 }),
  body('body').isString().bail().trim().isLength({ min: 2, max: 2000 }),
  checkInput,
  wrap(async (req, res) => {
    await db.create('announcements', {
      courseId: null,                                   // null = university-wide
      title: req.body.title, body: req.body.body,
      postedBy: req.user.userId, postedByName: req.user.fullName,
      postedAt: new Date().toISOString(),
    });
    await logEvent({ action: 'ANNOUNCEMENT_POSTED', req, details: { scope: 'university' } });
    res.json({ message: 'Announcement posted.' });
  })
);

module.exports = router;
