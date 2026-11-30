// ------------------------------------------------------------
// routes/shared.js - routes used by more than one role:
//   - announcements list
//   - file download (with permission checks)
// ------------------------------------------------------------
const express = require('express');
const fs = require('fs');
const { body } = require('express-validator');
const db = require('../db');
const { ROLES } = require('../roles');
const { requireLogin } = require('../middleware/auth');
const { checkInput, wrap } = require('../middleware/common');
const { storagePath } = require('../security/sandbox');
const { logEvent } = require('../logger');

const router = express.Router();
router.use(requireLogin);

// Announcements: university-wide ones + the ones of the user's own courses
router.post('/announcements/list', wrap(async (req, res) => {
  const all = await db.find('announcements');
  let courseIds = null;                                        // null = can see all (Admin, Student Affairs)
  if (req.user.role === ROLES.STUDENT) {
    courseIds = (await db.find('courses', [['studentIds', 'array-contains', req.user.userId]])).map((c) => c.courseId);
  } else if (req.user.role === ROLES.LECTURER) {
    courseIds = (await db.find('courses', [['lecturerIds', 'array-contains', req.user.userId]])).map((c) => c.courseId);
  }
  const visible = all.filter((a) => !a.courseId || courseIds === null || courseIds.includes(a.courseId));
  visible.sort((a, b) => b.postedAt.localeCompare(a.postedAt));
  res.json(visible.slice(0, 50).map((a) => ({
    title: a.title, body: a.body, course: a.courseCode || 'University-wide',
    postedBy: a.postedByName, postedAt: a.postedAt,
  })));
}));

// Download a file. The server checks the user is allowed to see it
// (stops IDOR: a student cannot download another student's submission).
router.post(
  '/files/download',
  body('kind').isIn(['material', 'submission']),
  body('id').isString().bail().isLength({ min: 1, max: 64 }).matches(/^[A-Za-z0-9_-]+$/),
  checkInput,
  wrap(async (req, res) => {
    const { kind, id } = req.body;
    const me = req.user;
    let item = null;
    let allowed = false;

    if (kind === 'material') {
      item = await db.get('materials', id);
      const course = item && (await db.get('courses', item.courseId));
      allowed = Boolean(course) && (
        (me.role === ROLES.LECTURER && (course.lecturerIds || []).includes(me.userId)) ||
        (me.role === ROLES.STUDENT && (course.studentIds || []).includes(me.userId)));
    } else {
      item = await db.get('submissions', id);
      const course = item && (await db.get('courses', item.courseId));
      allowed = Boolean(item) && (
        (me.role === ROLES.STUDENT && item.studentId === me.userId) ||
        (me.role === ROLES.LECTURER && Boolean(course) && (course.lecturerIds || []).includes(me.userId)));
    }

    if (!allowed) {
      await logEvent({ action: 'ACCESS_DENIED', req, result: 'denied', details: { reason: 'download not allowed', kind, id } });
      return res.status(403).json({ error: 'You are not allowed to download this file.' });
    }
    const file = storagePath(item.fileName);
    if (!fs.existsSync(file)) return res.status(404).json({ error: 'File not found.' });

    await logEvent({ action: 'FILE_DOWNLOADED', req, details: { kind, id } });
    // "attachment" + octet-stream: the browser saves the file, it never opens/runs it
    res.set('Content-Type', 'application/octet-stream');
    res.attachment(item.originalName);
    fs.createReadStream(file).pipe(res);
  })
);

module.exports = router;
