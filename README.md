# SafeLearn LMS

A secure Learning Management System for KH6000CMD Security.
Student: Marwa Gamal Ahmed Abdelmageed (202301527)

- **Frontend:** HTML, CSS, JavaScript (display only, every request is POST with the login token)
- **Backend:** Node.js + Express (all logic, security checks)
- **Database:** Firebase Cloud Firestore (NoSQL)
- **Hosting:** Ubuntu Server VM, UFW firewall, Nginx + ModSecurity WAF (see `DEPLOYMENT.md`)

## Folder structure

```
safelearn/
├── server.js                  main server: security headers, POST-only API, routes
├── src/
│   ├── config.js              settings from .env (refuses weak/missing secrets)
│   ├── roles.js               the 4 roles and their dashboard pages
│   ├── db.js                  database access (Firestore, or a local file for testing)
│   ├── logger.js              security logging (log file + "logs" collection)
│   ├── middleware/
│   │   ├── auth.js            token check + role check on every request
│   │   └── common.js          POST only, input validation, safe error messages
│   ├── security/
│   │   ├── passwords.js       password rules + bcrypt hashing
│   │   ├── tokens.js          signed login token (JWT, 30 minutes)
│   │   └── sandbox.js         safe file upload: check files in the sandbox
│   └── routes/
│       ├── auth.js            login, logout, change password
│       ├── admin.js           Admin dashboard API
│       ├── affairs.js         Student Affairs dashboard API
│       ├── lecturer.js        Lecturer dashboard API
│       ├── student.js         Student dashboard API
│       └── shared.js          announcements + file download (with permission checks)
├── public/                    the frontend (HTML, CSS, JS)
├── scripts/
│   ├── seed.js                create the first accounts (random passwords)
│   ├── backup.js              encrypted database backup
│   └── security-tests.js      attack tests that prove the security measures work
├── firebase/firestore.rules   blocks all direct database access from browsers
└── deploy/                    UFW, Nginx, ModSecurity and systemd files for the VM
```

## Run it on your laptop

1. Install **Node.js 20 or newer** from nodejs.org.
2. Open a terminal **inside this folder** and install the libraries:
   ```
   npm install
   ```
3. Create your settings file:
   ```
   cp .env.example .env
   ```
   Open `.env` and fill in:
   - `JWT_SECRET` and `BACKUP_KEY`: generate each one with
     `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`
   - To test quickly **without Firebase**, set `DB_MODE=local`.
   - To use **Firebase**, keep `DB_MODE=firestore` and set `FIREBASE_SERVICE_ACCOUNT_PATH` (see below).
4. Create the first accounts (passwords are printed once, write them down):
   ```
   npm run seed
   ```
5. Start the server:
   ```
   npm start
   ```
6. Open **http://localhost:3000** and log in.

## Connect Firebase (the real database)

1. Go to console.firebase.google.com, create a project, then **Build → Firestore Database → Create database**.
2. **Firestore → Rules:** paste `firebase/firestore.rules` and click **Publish**.
3. **Project settings → Service accounts → Generate new private key.** This downloads a JSON key file.
4. Move the key file **outside** the project folder, and put its path in `.env` (`FIREBASE_SERVICE_ACCOUNT_PATH`).
5. Turn on **2-step verification** for the Google account that owns the Firebase project.

## Run the security tests

With the server running, in a second terminal:
```
npm run test:security
```
The results are saved to `test-results.md` (use them as evidence in the report).
Note: the last test triggers the rate limit, so wait one minute before logging in again.

## Other commands

| Command | What it does |
|---|---|
| `npm run backup` | Saves an encrypted copy of the database in `backups/` |
| `npm audit` | Checks the libraries for known vulnerabilities |
| `node scripts/seed.js --admin` | Creates only the first Admin account (for the real deployment) |
