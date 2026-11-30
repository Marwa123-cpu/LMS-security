// ============================================================
// SafeLearn LMS - main server file
// Node.js + Express backend (proposal section 4).
// ALL logic lives on the server; the frontend only displays.
// ============================================================
const config = require('./src/config');            // stops the server if a secret is missing
const express = require('express');
const helmet = require('helmet');
const { postOnly, errorHandler } = require('./src/middleware/common');
const { fileLogger } = require('./src/logger');

const app = express();

// Behind Nginx (on the Ubuntu VM) we trust ONE proxy so the real visitor IP is logged
if (config.trustProxy) app.set('trust proxy', 1);
app.disable('x-powered-by');                         // do not reveal "Express"

// ---------- Security headers (proposal 5.2 "helmet") ----------
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],                       // only our own JS files, no inline scripts
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        fontSrc: ["'self'"],                        // ZAP finding: helmet's default allowed any https: font
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],                  // cannot be put inside an iframe (clickjacking)
        formAction: ["'self'"],
        baseUri: ["'self'"],
        // only on the VM (HTTPS through Nginx); on a laptop over http it would break the page
        upgradeInsecureRequests: config.trustProxy ? [] : null,
      },
    },
    referrerPolicy: { policy: 'no-referrer' },
  })
);

// ---------- Read request bodies (small size limit) ----------
app.use(express.json({ limit: '20kb', strict: true }));

// ---------- API: POST requests only (proposal 5.1) ----------
const api = express.Router();
api.use(postOnly);
// ZAP finding (cache-control): API answers contain personal data (grades, names),
// so browsers and proxies must never store them.
api.use((req, res, next) => { res.set('Cache-Control', 'no-store'); res.set('Pragma', 'no-cache'); next(); });
api.use('/auth', require('./src/routes/auth'));
api.use('/admin', require('./src/routes/admin'));
api.use('/affairs', require('./src/routes/affairs'));
api.use('/lecturer', require('./src/routes/lecturer'));
api.use('/student', require('./src/routes/student'));
api.use('/common', require('./src/routes/shared'));
api.use((req, res) => res.status(404).json({ error: 'Not found.' }));
app.use('/api', api);

// ---------- Frontend files (HTML, CSS, JS) ----------
app.use(express.static(config.dirs.public, { index: 'roles.html', dotfiles: 'deny' }));
app.use((req, res) => res.status(404).send('Page not found'));

// ---------- Safe error messages (proposal 5.2) ----------
app.use(errorHandler);

app.listen(config.port, '127.0.0.1', () => {
  // 127.0.0.1 = only reachable from this machine. Visitors come through Nginx.
  fileLogger.info({ action: 'SERVER_STARTED', port: config.port, dbMode: config.dbMode });
  console.log(`SafeLearn is running on http://localhost:${config.port}  (database: ${config.dbMode})`);
});