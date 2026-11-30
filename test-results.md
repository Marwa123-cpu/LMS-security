# SafeLearn security test results

Run on 2026-11-30T13:04:51.123Z against http://127.0.0.1:3000 (database: realtime)

**56 of 56 tests passed**

| # | Area | Test | Expected | Result | Pass |
|---|---|---|---|---|---|
| 1 | POST only | GET request to the API is refused | HTTP 405 | HTTP 405 Only POST requests are allowed. | PASS |
| 2 | POST only | PUT request to the API is refused | HTTP 405 | HTTP 405 Only POST requests are allowed. | PASS |
| 3 | Token | Request without a token is refused | HTTP 401 | HTTP 401 Please log in. | PASS |
| 4 | Token | Tampered token (role changed to Admin) is refused | HTTP 401 | HTTP 401 Your session has expired. Please log in again. | PASS |
| 5 | Token | Unsigned token ("alg: none") is refused | HTTP 401 | HTTP 401 Your session has expired. Please log in again. | PASS |
| 6 | Token | Server renews the 30-minute session (X-New-Token header) | header present | header present | PASS |
| 7 | RBAC | Student cannot open Admin user list | HTTP 403 | HTTP 403 You do not have permission to do this. | PASS |
| 8 | RBAC | Student Affairs cannot create Admin accounts | HTTP 403 | HTTP 403 You do not have permission to do this. | PASS |
| 9 | RBAC | Admin cannot change grades | HTTP 403 | HTTP 403 You do not have permission to do this. | PASS |
| 10 | RBAC | Lecturer cannot open a course they do not teach | HTTP 403 | HTTP 403 You do not teach this course. | PASS |
| 11 | RBAC | Student cannot see materials of a course they are not enrolled in | HTTP 403 | HTTP 403 You are not enrolled in this course. | PASS |
| 12 | Sandbox | Program renamed to .pdf (MZ header) is rejected | HTTP 400 | HTTP 400 File rejected: The file is a program (executable). | PASS |
| 13 | Sandbox | EICAR virus test file is rejected | HTTP 400 | HTTP 400 File rejected: Virus signature found (EICAR). | PASS |
| 14 | Sandbox | PDF with hidden JavaScript is rejected | HTTP 400 | HTTP 400 File rejected: PDF contains scripts or embedded files. | PASS |
| 15 | Sandbox | Word file with macros is rejected | HTTP 400 | HTTP 400 File rejected: Office file contains macros. | PASS |
| 16 | Sandbox | ZIP containing an .exe is rejected | HTTP 400 | HTTP 400 File rejected: Dangerous file inside the archive (run-me.exe). | PASS |
| 17 | Sandbox | Fake image containing PHP code is rejected | HTTP 400 | HTTP 400 File rejected: File content does not match its type. | PASS |
| 18 | Sandbox | Not-allowed file type (.html) is rejected | HTTP 400 | HTTP 400 File rejected: File type not allowed. | PASS |
| 19 | Sandbox | File bigger than 10 MB is rejected | HTTP 400 | HTTP 400 The file is too large (maximum 10 MB). | PASS |
| 20 | Sandbox | Rejected files are deleted from the sandbox | 0 files left | 0 files left | PASS |
| 21 | Sandbox | Clean PDF is accepted | HTTP 200 | HTTP 200 Submitted successfully. The file passed all safety checks. | PASS |
| 22 | RBAC | Student B cannot download Student A's submission (IDOR) | HTTP 403 | HTTP 403 You are not allowed to download this file. | PASS |
| 23 | RBAC | Student A can download their own submission | HTTP 200 | HTTP 200 | PASS |
| 24 | RBAC | Student B's grade list does not include Student A's grade | 0 rows | 0 rows | PASS |
| 25 | RBAC | Draft grade is hidden from the student until published | Not published yet | Not published yet | PASS |
| 26 | Injection | NoSQL injection in login ({"$ne": null} as email) is refused | HTTP 400 | HTTP 400 Some of the information is missing or not valid. | PASS |
| 27 | Injection | Object instead of text in an ID field is refused | HTTP 400 | HTTP 400 Some of the information is missing or not valid. | PASS |
| 28 | Injection | Path traversal ID ("../../etc/passwd") is refused | HTTP 400 | HTTP 400 Some of the information is missing or not valid. | PASS |
| 29 | Injection | XSS text is returned as plain text (browser shows it with textContent, it never runs) | returned unchanged as text | returned unchanged as text | PASS |
| 30 | Errors | Broken request gives a general error (no technical details) | HTTP 400 "Invalid request." | HTTP 400 "Invalid request." | PASS |
| 31 | Passwords | Password shorter than 10 characters is refused | HTTP 400 | HTTP 400 Password must be at least 10 characters. | PASS |
| 32 | Passwords | Password without numbers is refused | HTTP 400 | HTTP 400 Password must contain numbers. | PASS |
| 33 | Passwords | Password is stored as a bcrypt hash, not plain text | starts with $2 | $2a$ | PASS |
| 34 | Headers | Content-Security-Policy header is set | present | present | PASS |
| 35 | Headers | X-Content-Type-Options: nosniff | nosniff | nosniff | PASS |
| 36 | Headers | Strict-Transport-Security (HTTPS only) header is set | present | present | PASS |
| 37 | Headers | X-Powered-By header is hidden | absent | absent | PASS |
| 38 | Headers | CSP has no wildcard font source (ZAP finding fixed) | font-src 'self' | font-src 'self' | PASS |
| 39 | Headers | API answers are never cached (Cache-Control: no-store) | no-store | no-store | PASS |
| 40 | Token | Old token cannot be used after logout | HTTP 401 | HTTP 401 Your session has expired. Please log in again. | PASS |
| 41 | Lock | After 5 wrong passwords even the CORRECT password is refused | HTTP 401 locked | HTTP 401 Account is locked for 15 minutes after too many wrong passwords. | PASS |
| 42 | Logging | "LOGIN_FAILED" events are logged | logged | logged | PASS |
| 43 | Logging | "ACCOUNT_LOCKED" events are logged | logged | logged | PASS |
| 44 | Logging | "ACCESS_DENIED" events are logged | logged | logged | PASS |
| 45 | Logging | "HARMFUL_FILE" events are logged | logged | logged | PASS |
| 46 | Logging | "GRADE_CHANGED" events are logged | logged | logged | PASS |
| 47 | Logging | "LOGOUT" events are logged | logged | logged | PASS |
| 48 | Logging | Passwords and tokens never appear in the logs | not found | not found | PASS |
| 49 | Privacy | Sign-up WITHOUT accepting the privacy notice is refused | HTTP 400 | HTTP 400 Please read and accept the privacy notice to create an account. | PASS |
| 50 | Privacy | Student cannot delete accounts | HTTP 403 | HTTP 403 You do not have permission to do this. | PASS |
| 51 | Privacy | Delete is refused if the typed email does not match | HTTP 400 | HTTP 400 The email you typed does not match. Nothing was deleted. | PASS |
| 52 | Privacy | Admin can delete an account permanently (right to erasure) | HTTP 200 | HTTP 200 Account deleted permanently, with 0 submission(s) and their files. | PASS |
| 53 | Privacy | Deleted account no longer exists in the database | not found | not found | PASS |
| 54 | Lock | Change-password: 5 wrong current passwords lock the account and end the session | HTTP 401 locked, then 401 | HTTP 401, then 401 | PASS |
| 55 | Logging | Unknown email typed at login is not stored in the logs (only a hash) | not found | not found | PASS |
| 56 | Rate limit | Too many failed logins in one minute are blocked (HTTP 429) | HTTP 429 | HTTP 429 after 3 more tries | PASS |
