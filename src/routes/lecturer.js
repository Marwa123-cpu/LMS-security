// ------------------------------------------------------------
// routes/lecturer.js - Lecturer role (proposal section 2).
// CAN: upload materials, create assignments, grade and publish grades,
//      post course announcements.
// CANNOT: access courses they do not teach  -> teaches() is checked on
//         EVERY route (OWASP A01 Broken Access Control).
// ------------------------------------------------------------
const express = require('express');
const { body } = require('express-validator');
const db = require('../db');
const { ROLES } = require('../roles');
const { requireLogin, requireRole } = require('../middleware/auth');
const { checkInput, wrap } = require('../middleware/common');
const { receiveFile, processUpload } = require('../security/sandbox');
const { logEvent } = require('../logger');

const router = express.Router();
router.use(requireLogin, requireRole(ROLES.LECTURER));

const id = (name) => body(name).isString().bail().trim().isLength({ min: 1, max: 64 }).matches(/^[A-Za-z0-9_-]+$/);

// Returns the course ONLY if this lecturer teaches it, otherwise null (+ log)
async function teaches(req, courseId) {
  const course = await db.get('courses', courseId);
  if (course && (course.lecturerIds || []).includes(req.user.userId)) return course;
  await logEvent({ action: 'ACCESS_DENIED', req, result: 'denied', details: { reason: 'not teaching course', courseId } });
  return null;
}
const denied = (res) => res.status(403).json({ error: 'You do not teach this course.' });

router.post('/courses/list', wrap(async (req, res) => {
  const courses = await db.find('courses', [['lecturerIds', 'array-contains', req.user.userId]]);
  res.json(courses.map((c) => ({ courseId: c.courseId, code: c.code, title: c.title, students: (c.studentIds || []).length })));
}));

// ---------- MATERIALS ----------
router.post('/materials/list', id('courseId'), checkInput, wrap(async (req, res) => {
  if (!(await teaches(req, req.body.courseId))) return denied(res);
  const items = await db.find('materials', [['courseId', '==', req.body.courseId]]);
  res.json(items.map(({ materialId, title, originalName, uploadedAt }) => ({ materialId, title, originalName, uploadedAt })));
}));

router.post(
  '/materials/upload',
  receiveFile,                                                 // 1. file goes into the sandbox
  id('courseId'),
  body('title').isString().bail().trim().isLength({ min: 2, max: 100 }),
  checkInput,
  wrap(async (req, res) => {
    if (!(await teaches(req, req.body.courseId))) return denied(res);
    const result = await processUpload(req, 'material');       // 2. checked in the sandbox
    if (!result.ok) return res.status(400).json({ error: `File rejected: ${result.reason}` });
    await db.create('materials', {                             // 3. only safe files are saved
      courseId: req.body.courseId, title: req.body.title,
      fileName: result.storedName, originalName: result.originalName,
      uploadedBy: req.user.userId, uploadedAt: new Date().toISOString(),
    });
    res.json({ message: 'Material uploaded. The file passed all safety checks.' });
  })
);

// ---------- ASSIGNMENTS ----------
router.post('/assignments/list', id('courseId'), checkInput, wrap(async (req, res) => {
  if (!(await teaches(req, req.body.courseId))) return denied(res);
  const items = await db.find('assignments', [['courseId', '==', req.body.courseId]]);
  res.json(items.sort((a, b) => a.dueDate.localeCompare(b.dueDate)));
}));

router.post(
  '/assignments/create',
  id('courseId'),
  body('title').isString().bail().trim().isLength({ min: 2, max: 100 }),
  body('description').isString().bail().trim().isLength({ max: 2000 }),
  body('dueDate').isString().bail().isISO8601(),
  body('maxMark').isInt({ min: 1, max: 1000 }).toInt(),
  checkInput,
  wrap(async (req, res) => {
    if (!(await teaches(req, req.body.courseId))) return denied(res);
    const a = await db.create('assignments', {
      courseId: req.body.courseId, title: req.body.title, description: req.body.description,
      dueDate: new Date(req.body.dueDate).toISOString(), maxMark: req.body.maxMark,
      createdBy: req.user.userId, createdAt: new Date().toISOString(),
    });
    await logEvent({ action: 'ASSIGNMENT_CREATED', req, details: { assignmentId: a.assignmentId } });
    res.json({ message: 'Assignment created.' });
  })
);

// ---------- SUBMISSIONS AND GRADES ----------
router.post('/submissions/list', id('assignmentId'), checkInput, wrap(async (req, res) => {
  const a = await db.get('assignments', req.body.assignmentId);
  if (!a || !(await teaches(req, a.courseId))) return denied(res);
  const subs = await db.find('submissions', [['assignmentId', '==', a.assignmentId]]);
  const students = await db.find('users', [['role', '==', ROLES.STUDENT]]);
  const names = Object.fromEntries(students.map((u) => [u.userId, u.fullName]));
  res.json({
    assignment: { title: a.title, maxMark: a.maxMark },
    submissions: subs.map((s) => ({
      submissionId: s.submissionId, student: names[s.studentId] || 'Unknown',
      originalName: s.originalName, submittedAt: s.submittedAt, late: s.late,
      mark: s.mark, feedback: s.feedback, gradeStatus: s.gradeStatus,
    })),
  });
}));

router.post(
  '/grade',
  id('submissionId'),
  body('mark').isInt({ min: 0, max: 1000 }).toInt(),
  body('feedback').isString().bail().trim().isLength({ max: 1000 }),
  body('publish').custom((v) => typeof v === 'boolean'),
  checkInput,
  wrap(async (req, res) => {
    const s = await db.get('submissions', req.body.submissionId);
    const a = s && (await db.get('assignments', s.assignmentId));
    if (!a || !(await teaches(req, a.courseId))) return denied(res);
    if (req.body.mark > a.maxMark) return res.status(400).json({ error: `Mark cannot be more than ${a.maxMark}.` });

    await db.update('submissions', s.submissionId, {
      mark: req.body.mark, feedback: req.body.feedback,
      gradeStatus: req.body.publish ? 'published' : 'draft',
      gradedBy: req.user.userId, gradedAt: new Date().toISOString(),
    });
    // Every grade change is logged with the old and new mark (proposal 5.6)
    await logEvent({
      action: 'GRADE_CHANGED', req,
      details: { submissionId: s.submissionId, oldMark: s.mark ?? null, newMark: req.body.mark, status: req.body.publish ? 'published' : 'draft' },
    });
    res.json({ message: req.body.publish ? 'Grade saved and published.' : 'Grade saved as draft.' });
  })
);

// ---------- COURSE ANNOUNCEMENTS ----------
router.post(
  '/announcements/create',
  id('courseId'),
  body('title').isString().bail().trim().isLength({ min: 2, max: 100 }),
  body('body').isString().bail().trim().isLength({ min: 2, max: 2000 }),
  checkInput,
  wrap(async (req, res) => {
    const course = await teaches(req, req.body.courseId);
    if (!course) return denied(res);
    await db.create('announcements', {
      courseId: course.courseId, courseCode: course.code,
      title: req.body.title, body: req.body.body,
      postedBy: req.user.userId, postedByName: req.user.fullName,
      postedAt: new Date().toISOString(),
    });
    await logEvent({ action: 'ANNOUNCEMENT_POSTED', req, details: { courseId: course.courseId } });
    res.json({ message: 'Announcement posted.' });
  })
);

module.exports = router;
