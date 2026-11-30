// ------------------------------------------------------------
// routes/student.js - Student role (proposal section 2).
// CAN: view enrolled courses, download materials, submit assignments,
//      view own grades.
// CANNOT: see other students' data -> every query is filtered by the
//         logged-in student's ID taken from the TOKEN (never from the browser).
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
router.use(requireLogin, requireRole(ROLES.STUDENT));

const id = (name) => body(name).isString().bail().trim().isLength({ min: 1, max: 64 }).matches(/^[A-Za-z0-9_-]+$/);

async function enrolled(req, courseId) {
  const course = await db.get('courses', courseId);
  if (course && (course.studentIds || []).includes(req.user.userId)) return course;
  await logEvent({ action: 'ACCESS_DENIED', req, result: 'denied', details: { reason: 'not enrolled', courseId } });
  return null;
}
const denied = (res) => res.status(403).json({ error: 'You are not enrolled in this course.' });

router.post('/courses/list', wrap(async (req, res) => {
  const courses = await db.find('courses', [['studentIds', 'array-contains', req.user.userId]]);
  res.json(courses.map((c) => ({ courseId: c.courseId, code: c.code, title: c.title, department: c.department })));
}));

router.post('/materials/list', id('courseId'), checkInput, wrap(async (req, res) => {
  if (!(await enrolled(req, req.body.courseId))) return denied(res);
  const items = await db.find('materials', [['courseId', '==', req.body.courseId]]);
  res.json(items.map(({ materialId, title, originalName, uploadedAt }) => ({ materialId, title, originalName, uploadedAt })));
}));

router.post('/assignments/list', id('courseId'), checkInput, wrap(async (req, res) => {
  if (!(await enrolled(req, req.body.courseId))) return denied(res);
  const items = await db.find('assignments', [['courseId', '==', req.body.courseId]]);
  const mine = await db.find('submissions', [['studentId', '==', req.user.userId]]);
  res.json(items.map((a) => {
    const s = mine.find((x) => x.assignmentId === a.assignmentId);
    return {
      assignmentId: a.assignmentId, title: a.title, description: a.description,
      dueDate: a.dueDate, maxMark: a.maxMark,
      submitted: Boolean(s), submissionId: s ? s.submissionId : null, submittedAt: s ? s.submittedAt : null,
    };
  }));
}));

router.post(
  '/submit',
  receiveFile,                                       // 1. into the sandbox
  id('assignmentId'),
  checkInput,
  wrap(async (req, res) => {
    const a = await db.get('assignments', req.body.assignmentId);
    if (!a || !(await enrolled(req, a.courseId))) return denied(res);
    const existing = await db.findOne('submissions', [['studentId', '==', req.user.userId], ['assignmentId', '==', a.assignmentId]]);
    if (existing && existing.gradeStatus === 'published') {
      return res.status(400).json({ error: 'This assignment is already graded. You cannot submit again.' });
    }

    const result = await processUpload(req, 'submission');   // 2. checked in the sandbox
    if (!result.ok) return res.status(400).json({ error: `File rejected: ${result.reason}` });

    const now = new Date();
    const data = {
      fileName: result.storedName, originalName: result.originalName,
      submittedAt: now.toISOString(), late: now > new Date(a.dueDate),
    };
    if (existing) {
      await db.update('submissions', existing.submissionId, data);          // replace before grading
    } else {
      await db.create('submissions', {
        assignmentId: a.assignmentId, courseId: a.courseId, studentId: req.user.userId,
        ...data, mark: null, feedback: '', gradeStatus: 'not graded', gradedBy: null,
      });
    }
    res.json({ message: data.late ? 'Submitted (after the due date).' : 'Submitted successfully. The file passed all safety checks.' });
  })
);

// Only PUBLISHED grades are shown - drafts stay hidden
router.post('/grades/list', wrap(async (req, res) => {
  const mine = await db.find('submissions', [['studentId', '==', req.user.userId]]);
  const rows = [];
  for (const s of mine) {
    const a = await db.get('assignments', s.assignmentId);
    const c = a && (await db.get('courses', a.courseId));
    rows.push({
      course: c ? c.code : '', assignment: a ? a.title : '',
      mark: s.gradeStatus === 'published' ? `${s.mark} / ${a.maxMark}` : 'Not published yet',
      feedback: s.gradeStatus === 'published' ? s.feedback : '',
    });
  }
  res.json(rows);
}));

module.exports = router;
