// signup.js - sends the sign-up form. The SERVER checks everything and
// saves the new account in the database (Firebase Realtime Database).
'use strict';

const form = document.getElementById('signup-form');
const msg = document.getElementById('signup-msg');

// The role chosen on the first page (roles.html). No role yet -> go and choose one.
const ROLE_NAMES = { Student: 'Student', Lecturer: 'Lecturer', StudentAffairs: 'Student Affairs', Admin: 'Admin' };
const chosenRole = sessionStorage.getItem('safelearn_role');
if (!ROLE_NAMES[chosenRole]) window.location.replace('roles.html');
document.getElementById('chosen-role').textContent = ROLE_NAMES[chosenRole] || '';   // SECURITY: textContent
form.elements.role.value = chosenRole;   // pre-select the role (the SERVER still checks it)

form.addEventListener('submit', async (e) => {
  // SECURITY (5.1 POST requests only): send as POST, never in the URL
  e.preventDefault();

  // SECURITY (5.1 Display only): the page does NOT check the password rules,
  // whether the two passwords match, or whether the email is used.
  // The SERVER checks all of that, hashes the password with bcrypt and
  // saves the account. The page only shows the server's answer.
  const data = SafeLearn.formData(form);
  // REGULATIONS (GDPR / PDPL consent): send the tick as true or false.
  // The SERVER checks it and saves the date the user agreed.
  data.acceptPrivacy = form.elements.acceptPrivacy.checked;
  const r = await SafeLearn.post('/api/auth/signup', data);
  SafeLearn.message(msg, r);
  if (!r.ok) return;

  form.reset();

  // Staff role (Lecturer, Student Affairs, Admin): the SERVER saved it as
  // "waiting for approval", so there is no token - go back to the login page
  if (r.data.pending) {
    setTimeout(() => window.location.replace('index.html'), 3500);
    return;
  }

  // SECURITY (5.1 Login token): the server logs the new student in
  // by sending a signed token, kept for this tab only
  SafeLearn.setToken(r.data.token);
  setTimeout(() => window.location.replace(r.data.page), 1200);   // page chosen by the server
});
