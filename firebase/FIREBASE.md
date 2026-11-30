# SafeLearn - Firebase Realtime Database

- Project: safelearn-db241
- Console (view the saved data): https://console.firebase.google.com/project/safelearn-db241/database/safelearn-db241-default-rtdb/data
- Database address used by the server (in .env): https://safelearn-db241-default-rtdb.firebaseio.com
- Service account key (used only by the server): firebase/safelearn-db241-firebase-adminsdk-fbsvc-a9c87e5d57.json
- Security rules to paste in Realtime Database -> Rules: firebase/database.rules.json

Data is saved as:
  users/{userId}          fullName, email, role, passwordHash (bcrypt), isActive,
                          pendingApproval, failedLogins, tokenVersion, createdAt
  courses/{courseId}      code, title, department, lecturerIds, studentIds
  materials/, assignments/, submissions/, announcements/, logs/
