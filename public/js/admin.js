// admin.js - Admin dashboard. Only sends requests and displays answers.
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

// SECURITY: the list comes from the server WITHOUT password hashes (publicUser on the server)
async function loadUsers() {
  const r = await S.post('/api/admin/users/list');
  if (!r.ok) return;
  S.table($('users'), [
    { label: 'Name', key: 'fullName' },
    { label: 'Email', key: 'email' },
    { label: 'Role', key: 'role' },
    { label: 'Status', render: (u) => S.el('span', u.pendingApproval ? 'Waiting for approval' : (u.isActive ? 'Active' : 'Disabled')) },
    { label: 'Locked', render: (u) => S.el('span', u.locked ? 'Yes' : 'No') },
    {
      label: 'Actions',
      render: (u) => {
        const box = S.el('span');
        // SECURITY: the server refuses to disable your own account and logs the action
        // SECURITY: staff sign-ups stay pending until an Admin clicks Approve
        box.appendChild(S.button(u.pendingApproval ? 'Approve' : (u.isActive ? 'Disable' : 'Enable'), async () => {
          S.message($('users-msg'), await S.post('/api/admin/users/set-active', { userId: u.userId, isActive: !u.isActive }));
          loadUsers();
        }));
        box.appendChild(S.button('Unlock', async () => {
          S.message($('users-msg'), await S.post('/api/admin/users/unlock', { userId: u.userId }));
          loadUsers();
        }));
        // REGULATIONS (GDPR "right to erasure"): delete the account and its data permanently.
        // The Admin must type the user's email; the SERVER checks it matches before deleting.
        box.appendChild(S.button('Delete', async () => {
          const typed = window.prompt(`Delete ${u.fullName} permanently, with all their submissions and files?\nThis cannot be undone.\n\nType the user's email to confirm:`);
          if (typed === null) return;   // Cancel
          S.message($('users-msg'), await S.post('/api/admin/users/delete', { userId: u.userId, confirmEmail: typed }));
          loadUsers();
        }, 'small btn-danger'));
        return box;
      },
    },
  ], r.data);
  document.querySelectorAll('.user-select').forEach((sel) =>
    S.options(sel, r.data, 'userId', (u) => `${u.fullName} (${u.role})`));
  S.options($('lecturer-select'), r.data.filter((u) => u.role === 'Lecturer'), 'userId', (u) => u.fullName);
}

async function loadCourses() {
  const r = await S.post('/api/admin/courses/list');
  if (!r.ok) return;
  S.table($('courses'), [
    { label: 'Code', key: 'code' },
    { label: 'Title', key: 'title' },
    { label: 'Department', key: 'department' },
    { label: 'Lecturers', render: (c) => S.el('span', c.lecturers.join(', ')) },
    { label: 'Students', key: 'students' },
  ], r.data);
  S.options($('course-select'), r.data, 'courseId', (c) => `${c.code} - ${c.title}`);
}

// SECURITY (5.6 Logging): only Admin may read logs - the server checks this, not the page
async function loadLogs() {
  const r = await S.post('/api/admin/logs/list');
  if (!r.ok) return;
  S.table($('logs'), [
    { label: 'Time', render: (l) => S.el('span', S.date(l.createdAt)) },
    { label: 'Action', key: 'action' },
    { label: 'User ID', key: 'userId' },
    { label: 'IP address', key: 'ipAddress' },
    { label: 'Result', key: 'result' },
    // SECURITY: log details may contain attacker text (e.g. a fake email) - shown with textContent
    { label: 'Details', render: (l) => S.el('span', l.details ? JSON.stringify(l.details) : '') },
  ], r.data);
}

// Connect a form to an API route, show the answer, then reload the lists
// SECURITY: forms are sent as POST by S.post; password rules and roles are checked by the SERVER
function connect(formId, url, after) {
  const form = $(formId);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();                                    // SECURITY: no normal (GET) form submit
    const r = await S.post(url, S.formData(form));
    S.message($(`${formId}-msg`), r);
    if (r.ok) {
      form.reset();
      after();
    }
  });
}

(async () => {
  if (!(await S.startPage())) return;
  connect('create-user', '/api/admin/users/create', loadUsers);
  connect('set-role', '/api/admin/users/set-role', loadUsers);
  connect('reset-password', '/api/admin/users/reset-password', loadUsers);
  connect('create-course', '/api/admin/courses/create', loadCourses);
  connect('assign-lecturer', '/api/admin/courses/assign-lecturer', loadCourses);
  $('refresh-logs').addEventListener('click', loadLogs);
  loadUsers();
  loadCourses();
  loadLogs();
  S.loadAnnouncements($('announcements'));
})();
