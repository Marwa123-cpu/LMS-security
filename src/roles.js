// ------------------------------------------------------------
// roles.js - the 4 roles from proposal section 2 (RBAC).
// Each role has its own dashboard page.
// ------------------------------------------------------------
const ROLES = {
  ADMIN: 'Admin',                     // IT administrator, IT helpdesk, Information security officer
  AFFAIRS: 'StudentAffairs',          // Registrar, Exam officer, Academic advisor, President, VP, Dean, HoD
  LECTURER: 'Lecturer',               // Lecturer, Module leader, Teaching assistant, Librarian
  STUDENT: 'Student',                 // Undergraduate and postgraduate students
};

const ALL_ROLES = Object.values(ROLES);

// The page each role is sent to after login (the SERVER decides, not the browser)
const HOME_PAGE = {
  [ROLES.ADMIN]: '/admin.html',
  [ROLES.AFFAIRS]: '/affairs.html',
  [ROLES.LECTURER]: '/lecturer.html',
  [ROLES.STUDENT]: '/student.html',
};

module.exports = { ROLES, ALL_ROLES, HOME_PAGE };
