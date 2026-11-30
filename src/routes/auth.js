const crypto = require('crypto');
// ------------------------------------------------------------
// routes/auth.js - login, logout, "who am I", change password.
// Proposal 5.2 (token, bcrypt, rate limiting) and 5.5 (account lock, rules).
// ------------------------------------------------------------
const express = require('express');
const { body } = require('express-validator');
const rateLimit = require('express-rate-limit');
const db = require('../db');
const config = require('../config');
const { HOME_PAGE, ROLES, ALL_ROLES } = require('../roles');
const { verifyPassword, hashPassword, checkPasswordRules, DUMMY_HASH } = require('../security/passwords');
const { signToken } = require('../security/tokens');
const { requireLogin } = require('../middleware/auth');
const { checkInput, wrap } = require('../middleware/common');
const { logEvent } = require('../logger');

// Version of public/privacy.html - change it when the notice changes
const PRIVACY_VERSION = '1.0';

const router = express.Router();

// Rate limiting: max 10 FAILED login requests per minute from one IP (proposal 5.2)
const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: config.loginRateLimitPerMinute,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  handler: async (req, res) => {
    await logEvent({ action: 'RATE_LIMITED', req, result: 'denied', details: { path: req.originalUrl } });
    res.status(429).json({ error: 'Too many login attempts. Please wait one minute.' });
  },
});

const lower = (v) => (typeof v === 'string' ? v.toLowerCase() : v);

// ---------- LOGIN ----------
router.post(
  '/login',
  loginLimiter,
  body('email').isString().bail().trim().isLength({ max: 100 }).isEmail().customSanitizer(lower),
  body('password').isString().bail().isLength({ min: 1, max: 128 }),
  // The role chosen on the first page (optional, must be one of the 4 roles)
  body('role').optional().isIn(ALL_ROLES),
  checkInput,
  wrap(async (req, res) => {
    const { email, password, role } = req.body;
    const generic = { error: 'Invalid email or password.' };
    const user = await db.findOne('users', [['email', '==', email]]);

    if (!user) {
      await verifyPassword(password, DUMMY_HASH);               // same response time as a real user
      // PRIVACY (code review T-10): do not store the typed email in the log (it is personal
      // data, and users sometimes type their password into the email box). A short hash
      // still lets the Admin see that the same unknown address is tried again and again.
      const emailHash = crypto.createHash('sha256').update(email).digest('hex').slice(0, 12);
      await logEvent({ action: 'LOGIN_FAILED', req, result: 'failed', details: { emailHash, reason: 'unknown email' } });
      return res.status(401).json(generic);
    }

    // Account lock (proposal 5.5)
    if (user.lockUntil && new Date(user.lockUntil) > new Date()) {
      await logEvent({ action: 'LOGIN_BLOCKED_LOCKED', req, userId: user.userId, result: 'denied' });
      return res.status(401).json({ error: `Account is locked for ${config.lockMinutes} minutes after too many wrong passwords.` });
    }
    // SECURITY: staff accounts made through sign-up cannot log in until an Admin approves them
    if (user.pendingApproval) {
      await logEvent({ action: 'LOGIN_BLOCKED_PENDING', req, userId: user.userId, result: 'denied' });
      return res.status(401).json({ error: 'Your account is waiting for approval by the Admin.' });
    }
    if (!user.isActive) {
      await logEvent({ action: 'LOGIN_BLOCKED_DISABLED', req, userId: user.userId, result: 'denied' });
      return res.status(401).json(generic);
    }

    const correct = await verifyPassword(password, user.passwordHash);
    if (!correct) {
      const failed = (user.failedLogins || 0) + 1;
      if (failed >= config.maxFailedLogins) {
        const lockUntil = new Date(Date.now() + config.lockMinutes * 60 * 1000).toISOString();
        await db.update('users', user.userId, { failedLogins: 0, lockUntil });
        await logEvent({ action: 'ACCOUNT_LOCKED', req, userId: user.userId, result: 'denied', details: { failedLogins: failed } });
      } else {
        await db.update('users', user.userId, { failedLogins: failed });
      }
      await logEvent({ action: 'LOGIN_FAILED', req, userId: user.userId, result: 'failed', details: { reason: 'wrong password' } });
      return res.status(401).json(generic);
    }

    // SECURITY (RBAC): the role picked on the first page must be the account's REAL role
    // (checked only AFTER the password is correct, so it tells attackers nothing)
    if (role && role !== user.role) {
      await logEvent({ action: 'LOGIN_WRONG_ROLE', req, userId: user.userId, result: 'denied', details: { chosen: role } });
      return res.status(401).json({ error: 'This account does not belong to the role you chose. Please change the role.' });
    }

    await db.update('users', user.userId, { failedLogins: 0, lockUntil: null, lastLoginAt: new Date().toISOString() });
    await logEvent({ action: 'LOGIN_SUCCESS', req, userId: user.userId });
    res.json({ token: signToken(user), page: HOME_PAGE[user.role], fullName: user.fullName, role: user.role });
  })
);

// ---------- SIGN UP (new students) ----------
// SECURITY: max 5 sign-ups per 15 minutes from one IP (stops fake-account spam)
const signupLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false,
  handler: async (req, res) => {
    await logEvent({ action: 'RATE_LIMITED', req, result: 'denied', details: { path: req.originalUrl } });
    res.status(429).json({ error: 'Too many sign-ups from this device. Please try again later.' });
  },
});

router.post(
  '/signup',
  signupLimiter,
  // SECURITY (5.2 Server-side input validation): type, length and format of every field
  body('fullName').isString().bail().trim().isLength({ min: 2, max: 80 }).matches(/^[\p{L} .'-]+$/u),
  body('email').isString().bail().trim().isLength({ max: 100 }).isEmail().customSanitizer(lower),
  body('password').isString().bail().isLength({ max: 128 }),
  body('confirmPassword').isString().bail().isLength({ max: 128 }),
  // SECURITY: the role must be one of the 4 real roles (anything else is refused)
  body('role').isIn(ALL_ROLES),
  checkInput,
  wrap(async (req, res) => {
    const { fullName, email, password, confirmPassword, role } = req.body;

    // REGULATIONS (GDPR Articles 7 and 13, Egypt PDPL 151/2020): no account is
    // created unless the user agreed to the privacy notice. Checked on the SERVER,
    // so removing the checkbox in the browser does not help.
    if (req.body.acceptPrivacy !== true) {
      return res.status(400).json({ error: 'Please read and accept the privacy notice to create an account.' });
    }

    // SECURITY (5.5 Password rules): checked on the SERVER
    if (password !== confirmPassword) return res.status(400).json({ error: 'The two passwords do not match.' });
    const problem = checkPasswordRules(password);
    if (problem) return res.status(400).json({ error: problem });

    if (await db.findOne('users', [['email', '==', email]])) {
      await logEvent({ action: 'SIGNUP_FAILED', req, result: 'failed', details: { reason: 'email exists' } });
      return res.status(400).json({ error: 'This email cannot be used. If you already have an account, please log in.' });
    }

    // SECURITY (least privilege / RBAC): a STUDENT account works straight away.
    // A staff role (Lecturer, Student Affairs, Admin) is saved as "pending" and
    // CANNOT log in until an Admin approves it - otherwise anyone on the internet
    // could make themselves Admin.
    const isStudent = role === ROLES.STUDENT;

    // SECURITY (5.2 Password hashing): only the bcrypt hash is saved in the database
    const user = await db.create('users', {
      fullName, email, role,
      passwordHash: await hashPassword(password),
      isActive: isStudent, pendingApproval: !isStudent,
      failedLogins: 0, lockUntil: null, tokenVersion: 0,
      // REGULATIONS (GDPR accountability): proof of WHEN the user agreed and to WHICH version
      privacyAcceptedAt: new Date().toISOString(), privacyVersion: PRIVACY_VERSION,
      createdAt: new Date().toISOString(),
    });
    await logEvent({ action: isStudent ? 'USER_SIGNUP' : 'USER_SIGNUP_PENDING', req, userId: user.userId, details: { role } });

    if (!isStudent) {
      return res.json({ pending: true, message: 'Request sent. An Admin must approve your account before you can log in.' });
    }
    res.json({
      message: 'Account created. Opening your dashboard...',
      token: signToken(user), page: HOME_PAGE[user.role],
    });
  })
);

// ---------- LOGOUT ----------
// Increasing tokenVersion cancels the token immediately (it cannot be reused).
router.post(
  '/logout',
  requireLogin,
  wrap(async (req, res) => {
    const user = await db.get('users', req.user.userId);
    await db.update('users', user.userId, { tokenVersion: (user.tokenVersion || 0) + 1 });
    await logEvent({ action: 'LOGOUT', req });
    res.json({ message: 'Logged out.' });
  })
);

// ---------- WHO AM I (each page asks this first) ----------
router.post('/me', requireLogin, (req, res) => {
  res.json({ ...req.user, page: HOME_PAGE[req.user.role] });
});

// ---------- CHANGE MY PASSWORD ----------
router.post(
  '/change-password',
  requireLogin,
  body('currentPassword').isString().isLength({ min: 1, max: 128 }),
  body('newPassword').isString().isLength({ min: 1, max: 128 }),
  checkInput,
  wrap(async (req, res) => {
    const user = await db.get('users', req.user.userId);
    if (!(await verifyPassword(req.body.currentPassword, user.passwordHash))) {
      // SECURITY (code review T-09): wrong current passwords count towards the same
      // lockout as the login page, so someone with a stolen session cannot keep guessing.
      // At 5 failures the account is locked for 15 minutes AND the session is ended.
      const failed = (user.failedLogins || 0) + 1;
      if (failed >= config.maxFailedLogins) {
        const lockUntil = new Date(Date.now() + config.lockMinutes * 60 * 1000).toISOString();
        await db.update('users', user.userId, { failedLogins: 0, lockUntil, tokenVersion: (user.tokenVersion || 0) + 1 });
        await logEvent({ action: 'ACCOUNT_LOCKED', req, result: 'denied', details: { reason: 'wrong current password on change-password' } });
        return res.status(401).json({ error: `Account is locked for ${config.lockMinutes} minutes after too many wrong passwords.` });
      }
      await db.update('users', user.userId, { failedLogins: failed });
      await logEvent({ action: 'PASSWORD_CHANGE_FAILED', req, result: 'failed' });
      return res.status(400).json({ error: 'Current password is not correct.' });
    }
    const problem = checkPasswordRules(req.body.newPassword);
    if (problem) return res.status(400).json({ error: problem });

    await db.update('users', user.userId, {
      passwordHash: await hashPassword(req.body.newPassword),
      tokenVersion: (user.tokenVersion || 0) + 1,             // log out everywhere
      failedLogins: 0,
    });
    await logEvent({ action: 'PASSWORD_CHANGED', req });
    res.json({ message: 'Password changed. Please log in again.' });
  })
);

module.exports = router;
