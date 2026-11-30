// affairs.js - Student Affairs dashboard. Only sends requests and displays answers.
'use strict';

// SECURITY (5.1 - applies to this whole file):
//  - Display only: this file only sends requests and shows the answers.
//    The SERVER checks the role on every request (RBAC), so even if
//    someone changes this file in the browser, they cannot do more.
//  - POST + login token: all requests go through SafeLearn.post / upload /
//    download in api.js (always POST, token in the Authorization header).
//  - Show text safely: all data is drawn with S.table / S.el (textContent).


const S = SafeLearn;
const $ = (id) => document.getElementById(id);

async function loadStudents() {
  const r = await S.post('/api/affairs/students/list');
  if (!r.ok) return;
  S.table($('students'), [
    { label: 'Name', key: 'fullName' },
    { label: 'Email', key: 'email' },
    { label: 'Status', render: (u) => S.el('span', u.isActive ? 'Active' : 'Disabled') },
    { label: 'Added', render: (u) => S.el('span', S.date(u.createdAt)) },
  ], r.data);
  S.options($('student-select'), r.data, 'userId', (u) => `${u.fullName} (${u.email})`);
}

async function loadCourses() {
  const r = await S.post('/api/affairs/courses/list');
  if (!r.ok) return;
  S.table($('courses'), [
    { label: 'Code', key: 'code' },
    { label: 'Title', key: 'title' },
    { label: 'Department', key: 'department' },
    { label: 'Enrolled students', key: 'students' },
  ], r.data);
  document.querySelectorAll('.course-select').forEach((sel) =>
    S.options(sel, r.data, 'courseId', (c) => `${c.code} - ${c.title}`));
}

(async () => {
  if (!(await S.startPage())) return;

  // SECURITY: the server always creates a STUDENT account here, whatever the page sends
  $('create-student').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await S.post('/api/affairs/students/create', S.formData(e.target));
    S.message($('create-student-msg'), r);
    if (r.ok) { e.target.reset(); loadStudents(); }
  });

  $('enrol').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await S.post('/api/affairs/enrol', S.formData(e.target));
    S.message($('enrol-msg'), r);
    if (r.ok) loadCourses();
  });

  // SECURITY: read-only report - Student Affairs has no route to change grades
  $('report').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await S.post('/api/affairs/grades/report', S.formData(e.target));
    if (!r.ok) { S.message($('report-msg'), r); return; }
    $('report-msg').textContent = `${r.data.course} - ${r.data.students} enrolled students`;
    $('report-msg').className = 'msg';
    S.table($('report-table'), [
      { label: 'Assignment', key: 'assignment' },
      { label: 'Student', key: 'student' },
      { label: 'Mark', key: 'mark' },
      { label: 'Submitted', render: (x) => S.el('span', S.date(x.submittedAt)) },
    ], r.data.rows, 'No submissions yet.');
  });

  $('announce').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await S.post('/api/affairs/announcements/create', S.formData(e.target));
    S.message($('announce-msg'), r);
    if (r.ok) { e.target.reset(); S.loadAnnouncements($('announcements')); }
  });

  loadStudents();
  loadCourses();
  S.loadAnnouncements($('announcements'));
})();
