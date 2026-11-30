// login.js - sends the login form and opens the page the SERVER chooses.
'use strict';

const form = document.getElementById('login-form');
const msg = document.getElementById('login-msg');

// The role chosen on the first page (roles.html). No role yet -> go and choose one.
const ROLE_NAMES = { Student: 'Student', Lecturer: 'Lecturer', StudentAffairs: 'Student Affairs', Admin: 'Admin' };
const chosenRole = sessionStorage.getItem('safelearn_role');
if (!ROLE_NAMES[chosenRole]) window.location.replace('roles.html');
document.getElementById('chosen-role').textContent = ROLE_NAMES[chosenRole] || '';   // SECURITY: textContent

form.addEventListener('submit', async (e) => {
  // SECURITY (5.1 POST requests only): stop the browser's normal form
  // submit (which could put the password in the URL) and send a POST instead
  e.preventDefault();

  // SECURITY (5.1 Display only): the email, password AND role are checked by
  // the SERVER (bcrypt, account lock, rate limit, real role). The page only shows the answer.
  const data = SafeLearn.formData(form);
  data.role = chosenRole;
  const r = await SafeLearn.post('/api/auth/login', data);
  if (!r.ok) {
    SafeLearn.message(msg, r);
    return;
  }

  // SECURITY (5.1 Login token): keep the signed token for this tab only
  SafeLearn.setToken(r.data.token);

  // SECURITY (5.1 Display only): the SERVER decides which dashboard to open
  window.location.replace(r.data.page);
});
