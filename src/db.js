// ------------------------------------------------------------
// db.js - the ONLY file that talks to the database (proposal section 3).
//
// DB_MODE=firestore : Firebase Cloud Firestore through the Firebase Admin SDK.
//                     The Admin SDK uses a private service key (path in .env),
//                     so only this backend can read/write. Browsers are blocked
//                     by the Firestore Security Rules (firebase/firestore.rules).
// DB_MODE=realtime  : Firebase REALTIME DATABASE through the Firebase Admin SDK
//                     (the database SafeLearn uses). Same private service key.
//                     Browsers are blocked by firebase/database.rules.json.
// DB_MODE=local     : a JSON file in data/ - ONLY for testing on a laptop.
//
// Every function takes values as normal parameters. Queries are never built
// from text, so injection is not possible (OWASP A05).
// ------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('./config');

// The ID key stored inside each document (matches the proposal example "userId": "u_1001")
const ID_FIELD = {
  users: 'userId',
  courses: 'courseId',
  materials: 'materialId',
  assignments: 'assignmentId',
  submissions: 'submissionId',
  announcements: 'announcementId',
  logs: 'logId',
};

function idFieldOf(collection) {
  const field = ID_FIELD[collection];
  if (!field) throw new Error(`Unknown collection: ${collection}`);
  return field;
}

// ================= FIRESTORE =================
function firestoreBackend() {
  const { initializeApp, cert } = require('firebase-admin/app');
  const { getFirestore } = require('firebase-admin/firestore');

  if (!config.firebaseKeyPath || !fs.existsSync(config.firebaseKeyPath)) {
    console.error('[db] Firebase key file not found. Set FIREBASE_SERVICE_ACCOUNT_PATH in .env');
    process.exit(1);
  }
  const serviceAccount = JSON.parse(fs.readFileSync(config.firebaseKeyPath, 'utf8'));
  initializeApp({ credential: cert(serviceAccount) });
  const store = getFirestore();
  store.settings({ ignoreUndefinedProperties: true });

  const toObj = (doc) => (doc.exists ? doc.data() : null);

  return {
    async create(collection, data) {
      const ref = store.collection(collection).doc();          // Firestore makes a random ID
      const doc = { [idFieldOf(collection)]: ref.id, ...data };
      await ref.set(doc);
      return doc;
    },
    async get(collection, id) {
      if (typeof id !== 'string' || !id) return null;
      return toObj(await store.collection(collection).doc(id).get());
    },
    async update(collection, id, changes) {
      await store.collection(collection).doc(id).update(changes);
    },
    async remove(collection, id) {
      await store.collection(collection).doc(id).delete();
    },
    // filters: [[field, op, value], ...] where op is '==' or 'array-contains'
    async find(collection, filters = [], options = {}) {
      let query = store.collection(collection);
      for (const [field, op, value] of filters) query = query.where(field, op, value);
      if (options.orderBy) query = query.orderBy(options.orderBy, options.desc ? 'desc' : 'asc');
      if (options.limit) query = query.limit(options.limit);
      const snap = await query.get();
      return snap.docs.map((d) => d.data());
    },
  };
}

// ================= REALTIME DATABASE =================
// Data is saved as a tree:  /users/{userId}, /courses/{courseId}, /logs/{logId} ...
function realtimeBackend() {
  const { initializeApp, cert } = require('firebase-admin/app');
  const { getDatabase } = require('firebase-admin/database');

  if (!config.firebaseKeyPath || !fs.existsSync(config.firebaseKeyPath)) {
    console.error('[db] Firebase key file not found. Set FIREBASE_SERVICE_ACCOUNT_PATH in .env');
    process.exit(1);
  }
  if (!config.firebaseDatabaseUrl) {
    console.error('[db] FIREBASE_DATABASE_URL is missing in .env');
    process.exit(1);
  }
  const serviceAccount = JSON.parse(fs.readFileSync(config.firebaseKeyPath, 'utf8'));
  // SECURITY: the Admin SDK logs in with the PRIVATE service key - this key
  // never leaves the server, so browsers can never talk to the database.
  initializeApp({ credential: cert(serviceAccount), databaseURL: config.firebaseDatabaseUrl });
  const rtdb = getDatabase();

  // The Realtime Database refuses "undefined" values; this removes them
  const clean = (o) => JSON.parse(JSON.stringify(o));
  // Arrays come back as arrays, missing arrays as undefined (handled with "|| []" in the routes)
  const all = (snap) => {
    const v = snap.val() || {};
    return Object.values(v);
  };
  const matches = (doc, [field, op, value]) =>
    op === 'array-contains' ? Array.isArray(doc[field]) && doc[field].includes(value) : doc[field] === value;

  return {
    async create(collection, data) {
      const ref = rtdb.ref(collection).push();                  // random, unguessable ID
      const doc = clean({ [idFieldOf(collection)]: ref.key, ...data });
      await ref.set(doc);
      return doc;
    },
    async get(collection, id) {
      // SECURITY: IDs are only letters/numbers/-/_ so they cannot point to another path
      if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) return null;
      const snap = await rtdb.ref(`${collection}/${id}`).once('value');
      return snap.exists() ? snap.val() : null;
    },
    async update(collection, id, changes) {
      if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) throw new Error('Bad id');
      await rtdb.ref(`${collection}/${id}`).update(clean(changes));
    },
    async remove(collection, id) {
      if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) throw new Error('Bad id');
      await rtdb.ref(`${collection}/${id}`).remove();
    },
    // filters: [[field, op, value], ...]  op: '==' or 'array-contains'
    async find(collection, filters = [], options = {}) {
      let rows;
      if (filters.length >= 1 && filters[0][1] === '==') {
        // Fast path: let the database find matching children (uses the ".indexOn" rules)
        const [field, , value] = filters[0];
        const snap = await rtdb.ref(collection).orderByChild(field).equalTo(value).once('value');
        rows = all(snap).filter((d) => filters.slice(1).every((f) => matches(d, f)));
      } else if (filters.length === 0 && options.orderBy && options.limit) {
        // e.g. the latest 200 logs
        const snap = await rtdb.ref(collection).orderByChild(options.orderBy).limitToLast(options.limit).once('value');
        rows = all(snap);
      } else {
        rows = all(await rtdb.ref(collection).once('value')).filter((d) => filters.every((f) => matches(d, f)));
      }
      if (options.orderBy) {
        const k = options.orderBy;
        rows.sort((a, b) => (a[k] > b[k] ? 1 : a[k] < b[k] ? -1 : 0));
        if (options.desc) rows.reverse();
      }
      if (options.limit) rows = rows.slice(0, options.limit);
      return rows;
    },
  };
}

// ================= LOCAL JSON (testing only) =================
function localBackend() {
  fs.mkdirSync(config.dirs.data, { recursive: true, mode: 0o700 });
  const file = path.join(config.dirs.data, 'localdb.json');
  let data = {};
  // Re-read the file every time, so scripts (seed, tests) and the server see the same data
  const load = () => {
    data = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
  };

  const save = () => {
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, file);                                  // safe write: never half-written
  };
  const table = (c) => (data[c] = data[c] || {});
  const copy = (o) => (o ? JSON.parse(JSON.stringify(o)) : null);
  const matches = (doc, [field, op, value]) =>
    op === 'array-contains' ? Array.isArray(doc[field]) && doc[field].includes(value) : doc[field] === value;

  return {
    async create(collection, doc) {
      load();
      const id = crypto.randomBytes(10).toString('hex');
      const full = { [idFieldOf(collection)]: id, ...copy(doc) };
      table(collection)[id] = full;
      save();
      return copy(full);
    },
    async get(collection, id) {
      load();
      if (typeof id !== 'string' || !id) return null;
      return copy(table(collection)[id] || null);
    },
    async update(collection, id, changes) {
      load();
      const t = table(collection);
      if (!t[id]) throw new Error('Not found');
      t[id] = { ...t[id], ...copy(changes) };
      save();
    },
    async remove(collection, id) {
      load();
      delete table(collection)[id];
      save();
    },
    async find(collection, filters = [], options = {}) {
      load();
      let rows = Object.values(table(collection)).filter((d) => filters.every((f) => matches(d, f)));
      if (options.orderBy) {
        const k = options.orderBy;
        rows.sort((a, b) => (a[k] > b[k] ? 1 : a[k] < b[k] ? -1 : 0));
        if (options.desc) rows.reverse();
      }
      if (options.limit) rows = rows.slice(0, options.limit);
      return rows.map(copy);
    },
  };
}

const backend = config.dbMode === 'local' ? localBackend()
  : config.dbMode === 'realtime' ? realtimeBackend()
  : firestoreBackend();

module.exports = {
  ...backend,
  mode: config.dbMode,
  async findOne(collection, filters) {
    const rows = await backend.find(collection, filters, { limit: 1 });
    return rows[0] || null;
  },
};
