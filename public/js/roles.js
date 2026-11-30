// roles.js - first page: the user chooses a role, then goes to the login page.
'use strict';

// SECURITY (5.1 Display only): the chosen role is only remembered for the
// login/sign-up pages (sessionStorage, deleted when the tab closes).
// It is NOT put in the URL, and the SERVER always checks the account's
// real role - picking a role here never gives any extra rights.
document.querySelectorAll('.role-card').forEach((card) => {
  card.addEventListener('click', () => {
    sessionStorage.setItem('safelearn_role', card.dataset.role);
    window.location.href = 'index.html';
  });
});
