// student.js - Student dashboard. Only sends requests and displays answers.
// The server only ever returns THIS student's data.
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
const courseId = () => $('course-select').value;

async function loadCourses() {
  const r = await S.post('/api/student/courses/list');
  if (!r.ok) return;
  S.options($('course-select'), r.data, 'courseId', (c) => `${c.code} - ${c.title}`,
    r.data.length ? 'Choose a course...' : 'You are not enrolled in any course yet');
}

// SECURITY (A01): the server checks this student is ENROLLED in the course
async function loadMaterials() {
  const r = await S.post('/api/student/materials/list', { courseId: courseId() });
  if (!r.ok) return;
  S.table($('materials'), [
    { label: 'Title', key: 'title' },
    { label: 'File', key: 'originalName' },
    { label: 'Uploaded', render: (m) => S.el('span', S.date(m.uploadedAt)) },
    { label: '', render: (m) => S.button('Download', () => S.download('material', m.materialId)) },
  ], r.data);
}

async function loadAssignments() {
  const r = await S.post('/api/student/assignments/list', { courseId: courseId() });
  if (!r.ok) return;
  S.table($('assignments'), [
    { label: 'Title', key: 'title' },
    { label: 'Description', key: 'description' },
    { label: 'Due', render: (a) => S.el('span', S.date(a.dueDate)) },
    { label: 'Max mark', key: 'maxMark' },
    { label: 'My submission', render: (a) => (a.submitted
      ? S.button(`Submitted ${S.date(a.submittedAt)}`, () => S.download('submission', a.submissionId), 'small light')
      : S.el('span', 'Not submitted')) },
  ], r.data);
  S.options($('assignment-select'), r.data, 'assignmentId', (a) => a.title);
}

// SECURITY (A01): the server returns ONLY this student's grades (student ID taken from the token),
// and only grades that the lecturer has published
async function loadGrades() {
  const r = await S.post('/api/student/grades/list');
  if (!r.ok) return;
  S.table($('grades'), [
    { label: 'Course', key: 'course' },
    { label: 'Assignment', key: 'assignment' },
    { label: 'Mark', key: 'mark' },
    { label: 'Feedback', key: 'feedback' },
  ], r.data, 'No grades yet.');
}

(async () => {
  if (!(await S.startPage())) return;
  $('course-select').addEventListener('change', () => {
    if (!courseId()) return;
    loadMaterials();
    loadAssignments();
  });

  $('submit-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    // SECURITY: the file is checked by the server SANDBOX (type, size, viruses, scripts, macros);
    // harmful files are deleted and logged
    $('submit-msg').textContent = 'Uploading and checking the file...';
    const r = await S.upload('/api/student/submit', new FormData(e.target));
    S.message($('submit-msg'), r);
    if (r.ok) { e.target.reset(); loadAssignments(); loadGrades(); }
  });

  await loadCourses();
  loadGrades();
  S.loadAnnouncements($('announcements'));
})();
