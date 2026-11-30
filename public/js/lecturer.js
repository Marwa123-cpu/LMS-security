// lecturer.js - Lecturer dashboard. Only sends requests and displays answers.
// The server checks on every request that the lecturer teaches the course.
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
  const r = await S.post('/api/lecturer/courses/list');
  if (!r.ok) return;
  S.options($('course-select'), r.data, 'courseId', (c) => `${c.code} - ${c.title} (${c.students} students)`,
    r.data.length ? 'Choose a course...' : 'No courses assigned to you yet');
}

// SECURITY (A01): the server checks this lecturer TEACHES the chosen course on every request
async function loadMaterials() {
  if (!courseId()) return S.empty($('materials'));
  const r = await S.post('/api/lecturer/materials/list', { courseId: courseId() });
  if (!r.ok) return;
  S.table($('materials'), [
    { label: 'Title', key: 'title' },
    { label: 'File', key: 'originalName' },
    { label: 'Uploaded', render: (m) => S.el('span', S.date(m.uploadedAt)) },
    { label: '', render: (m) => S.button('Download', () => S.download('material', m.materialId)) },
  ], r.data);
}

async function loadAssignments() {
  if (!courseId()) return S.empty($('assignments'));
  const r = await S.post('/api/lecturer/assignments/list', { courseId: courseId() });
  if (!r.ok) return;
  S.table($('assignments'), [
    { label: 'Title', key: 'title' },
    { label: 'Due', render: (a) => S.el('span', S.date(a.dueDate)) },
    { label: 'Max mark', key: 'maxMark' },
    { label: '', render: (a) => S.button('Submissions', () => loadSubmissions(a.assignmentId)) },
  ], r.data);
}

// One small grade form per submission
function gradeForm(s) {
  const form = S.el('form', null, 'grade-form');
  const mark = S.el('input');
  mark.type = 'number'; mark.min = '0'; mark.placeholder = 'Mark';
  mark.value = s.mark === null || s.mark === undefined ? '' : s.mark;
  const feedback = S.el('input', null, 'feedback');
  feedback.placeholder = 'Feedback'; feedback.maxLength = 1000; feedback.value = s.feedback || '';
  const publish = S.el('input');
  publish.type = 'checkbox'; publish.checked = s.gradeStatus === 'published';
  const publishLabel = S.el('label', 'Publish');
  publishLabel.className = 'inline-label';
  publishLabel.prepend(publish);
  const save = S.el('button', 'Save', 'small');
  save.type = 'submit';
  form.append(mark, feedback, publishLabel, save);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    // SECURITY: the server checks the mark range (0..max mark), that you teach the course,
    // and logs the change with the old and new mark (GRADE_CHANGED)
    const r = await S.post('/api/lecturer/grade', {
      submissionId: s.submissionId, mark: mark.value, feedback: feedback.value, publish: publish.checked,
    });
    S.message($('grade-msg'), r);
  });
  return form;
}

let currentAssignment = null;
async function loadSubmissions(assignmentId) {
  currentAssignment = assignmentId;
  const r = await S.post('/api/lecturer/submissions/list', { assignmentId });
  if (!r.ok) return;
  $('submissions-title').textContent = `${r.data.assignment.title} (max mark ${r.data.assignment.maxMark})`;
  S.table($('submissions'), [
    { label: 'Student', key: 'student' },
    { label: 'Submitted', render: (s) => S.el('span', S.date(s.submittedAt) + (s.late ? ' (late)' : '')) },
    // SECURITY: download is allowed by the SERVER only for the course's lecturer or the student who submitted
    { label: 'File', render: (s) => S.button(s.originalName, () => S.download('submission', s.submissionId), 'small light') },
    { label: 'Status', key: 'gradeStatus' },
    { label: 'Grade', render: gradeForm },
  ], r.data.submissions, 'No submissions yet.');
}

function refreshCourse() {
  currentAssignment = null;
  S.empty($('submissions'));
  loadMaterials();
  loadAssignments();
}

(async () => {
  if (!(await S.startPage())) return;
  $('course-select').addEventListener('change', refreshCourse);

  $('upload-material').addEventListener('submit', async (e) => {
    e.preventDefault();
    // SECURITY: the file is NOT checked here - it goes to the server SANDBOX,
    // which checks its type, size and content before saving it
    const fd = new FormData(e.target);
    fd.append('courseId', courseId());
    $('upload-material-msg').textContent = 'Uploading and checking the file...';
    const r = await S.upload('/api/lecturer/materials/upload', fd);
    S.message($('upload-material-msg'), r);
    if (r.ok) { e.target.reset(); loadMaterials(); }
  });

  $('create-assignment').addEventListener('submit', async (e) => {
    e.preventDefault();
    const data = S.formData(e.target);
    data.courseId = courseId();
    data.dueDate = data.dueDate ? new Date(data.dueDate).toISOString() : '';   // format only - the server validates it
    const r = await S.post('/api/lecturer/assignments/create', data);
    S.message($('create-assignment-msg'), r);
    if (r.ok) { e.target.reset(); loadAssignments(); }
  });

  $('announce').addEventListener('submit', async (e) => {
    e.preventDefault();
    const data = S.formData(e.target);
    data.courseId = courseId();
    const r = await S.post('/api/lecturer/announcements/create', data);
    S.message($('announce-msg'), r);
    if (r.ok) { e.target.reset(); S.loadAnnouncements($('announcements')); }
  });

  await loadCourses();
  S.loadAnnouncements($('announcements'));
})();
