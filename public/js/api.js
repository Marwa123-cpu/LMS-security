// ============================================================
// api.js - shared helpers for all pages.
//
// Proposal 5.1 - Front End and client-side requests:
//   Display only            -> this file has NO business logic
//   POST requests only      -> send() always uses method 'POST'
//   Login token             -> sent in the Authorization header
//   Show user text safely   -> textContent only, never innerHTML
//   No secrets in frontend  -> no keys or passwords in any file in public/
//   HTTPS                   -> forceHttps() below
// ============================================================
'use strict';

const SafeLearn = (() => {

  // ----------------------------------------------------------
  // SECURITY (5.1 HTTPS): if the site is opened with http:// on a real
  // server, move to https:// so passwords and tokens are always encrypted.
  // (localhost is allowed for testing on a laptop.)
  // ----------------------------------------------------------
  (function forceHttps() {
    const local = ['localhost', '127.0.0.1'].includes(window.location.hostname);
    if (window.location.protocol === 'http:' && !local) {
      window.location.replace('https://' + window.location.host + window.location.pathname);
    }
  })();

  // ----------------------------------------------------------
  // SECURITY (5.1 Login token): the signed token (JWT) from the server is
  // kept in sessionStorage, so it is deleted when the tab is closed.
  // The token is never put in the URL and never written to the page.
  // ----------------------------------------------------------
  const TOKEN_KEY = 'safelearn_token';
  const getToken = () => sessionStorage.getItem(TOKEN_KEY);
  const setToken = (t) => sessionStorage.setItem(TOKEN_KEY, t);
  const clearToken = () => sessionStorage.removeItem(TOKEN_KEY);

  // SECURITY (5.1 Login token): the token goes in the Authorization header
  function authHeader() {
    const t = getToken();
    return t ? { Authorization: `Bearer ${t}` } : {};
  }

  // ----------------------------------------------------------
  // SECURITY (5.1 POST requests only): EVERY request to the backend goes
  // through this function, and the method is always POST. Data travels in
  // the request body, never in the URL (so it is not saved in history or logs).
  // ----------------------------------------------------------
  async function send(url, init) {
    const res = await fetch(url, {
      ...init,
      method: 'POST',               // SECURITY: always POST
      credentials: 'same-origin',   // SECURITY: only talk to our own server
      cache: 'no-store',            // SECURITY: do not keep private answers in the browser cache
    });

    // SECURITY (5.5 Auto logout): the server sends a new 30-minute token
    // after each request. If the user does nothing for 30 minutes, it expires.
    const fresh = res.headers.get('X-New-Token');
    if (fresh) setToken(fresh);

    // SECURITY: token expired or cancelled -> forget it and go to the login page
    if (res.status === 401 && !url.startsWith('/api/auth/login') && !url.startsWith('/api/auth/signup')) {
      clearToken();
      window.location.replace('/index.html');
    }
    return res;
  }

  async function post(url, data) {
    const res = await send(url, {
      headers: { 'Content-Type': 'application/json', ...authHeader() },
      body: JSON.stringify(data || {}),
    });
    const json = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data: json };
  }

  // File upload: the file is checked by the server SANDBOX, not here (5.1 Display only)
  async function upload(url, formData) {
    const res = await send(url, { headers: authHeader(), body: formData });
    const json = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data: json };
  }

  // File download: POST + token. The SERVER decides if this user may download it.
  async function download(kind, id) {
    const res = await send('/api/common/files/download', {
      headers: { 'Content-Type': 'application/json', ...authHeader() },
      body: JSON.stringify({ kind, id }),
    });
    if (!res.ok) {
      const json = await res.json().catch(() => ({}));
      return { ok: false, data: json };
    }
    const blob = await res.blob();
    const disposition = res.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="([^"]+)"/);
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = match ? match[1] : 'download';   // SECURITY: saved as a file, never opened as a page
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(link.href);
    return { ok: true };
  }

  // ----------------------------------------------------------
  // SECURITY (5.1 Show user text safely): every piece of data from the
  // server is put on the page with textContent. textContent shows text
  // as plain text, so "<script>" is displayed and NEVER runs (stops XSS).
  // innerHTML is not used anywhere in SafeLearn.
  // ----------------------------------------------------------
  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);   // SECURITY: textContent
    if (className) node.className = className;
    return node;
  }

  function empty(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  // Draws a table. columns: [{ label, key }] or [{ label, render: (row) => Node }]
  function table(container, columns, rows, emptyText = 'Nothing to show yet.') {
    empty(container);
    if (!rows || rows.length === 0) {
      container.appendChild(el('p', emptyText, 'muted'));
      return;
    }
    const wrap = el('div', null, 'table-wrap');
    const t = el('table');
    const head = t.createTHead().insertRow();
    columns.forEach((c) => head.appendChild(el('th', c.label)));
    const tbody = t.createTBody();
    rows.forEach((row) => {
      const tr = tbody.insertRow();
      columns.forEach((c) => {
        const td = tr.insertCell();
        if (c.render) td.appendChild(c.render(row));
        // SECURITY: textContent, never innerHTML
        else td.textContent = row[c.key] === undefined || row[c.key] === null ? '' : String(row[c.key]);
      });
    });
    wrap.appendChild(t);
    container.appendChild(wrap);
  }

  function options(select, items, valueKey, labelFn, placeholder = 'Choose...') {
    empty(select);
    const first = el('option', placeholder);
    first.value = '';
    select.appendChild(first);
    items.forEach((it) => {
      const o = el('option', labelFn(it));   // SECURITY: textContent
      o.value = it[valueKey];
      select.appendChild(o);
    });
  }

  // Shows the SERVER's answer (success or error). The page does not decide anything.
  function message(box, result, okText) {
    box.textContent = result.ok ? (result.data.message || okText || 'Done.') : (result.data.error || 'Something went wrong.');
    box.className = result.ok ? 'msg ok' : 'msg error';
  }

  function date(iso) {
    return iso ? new Date(iso).toLocaleString() : '';
  }

  function button(text, onClick, className) {
    const b = el('button', text, className || 'small');
    b.type = 'button';
    b.addEventListener('click', onClick);
    return b;
  }

  function formData(form) {
    return Object.fromEntries(new FormData(form).entries());
  }

  // ----------------------------------------------------------
  // SECURITY (5.1 Display only): every dashboard first asks the SERVER
  // "who am I?". The server answers with the user's role and the page
  // they are allowed to open. If someone opens another role's page, the
  // server's answer sends them back to their own page - and even if they
  // stayed, every API request would be refused (403) by the server.
  // ----------------------------------------------------------
  async function startPage() {
    if (!getToken()) {
      window.location.replace('/index.html');
      return null;
    }
    const me = await post('/api/auth/me');
    if (!me.ok) return null;
    if (me.data.page !== window.location.pathname) {
      window.location.replace(me.data.page);
      return null;
    }
    // Display the user's name and role (textContent only)
    document.getElementById('who').textContent = me.data.fullName;
    const avatar = document.getElementById('avatar');
    if (avatar) avatar.textContent = (me.data.fullName || '?').trim().charAt(0).toUpperCase();
    const welcome = document.getElementById('welcome-name');
    if (welcome) welcome.textContent = me.data.fullName.split(' ')[0];

    // SECURITY: logout tells the server to cancel the token, then forgets it
    document.getElementById('logout').addEventListener('click', async () => {
      await post('/api/auth/logout');
      clearToken();
      window.location.replace('/index.html');
    });
    setupPasswordForm();
    return me.data;
  }

  function setupPasswordForm() {
    const form = document.getElementById('password-form');
    if (!form) return;
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      // SECURITY: the password rules are checked by the SERVER, not here
      const r = await post('/api/auth/change-password', formData(form));
      message(document.getElementById('password-msg'), r);
      if (r.ok) {
        clearToken();
        setTimeout(() => window.location.replace('/index.html'), 1500);
      }
    });
  }

  async function loadAnnouncements(container) {
    const r = await post('/api/common/announcements/list');
    empty(container);
    if (!r.ok || r.data.length === 0) {
      container.appendChild(el('p', 'No announcements yet.', 'muted'));
      return;
    }
    r.data.forEach((a) => {
      const box = el('div', null, 'announcement');
      box.appendChild(el('h4', a.title));
      box.appendChild(el('p', a.body));    // SECURITY: shown as TEXT - a <script> here never runs
      box.appendChild(el('small', `${a.course} · ${a.postedBy} · ${date(a.postedAt)}`, 'muted'));
      container.appendChild(box);
    });
  }

  return { getToken, setToken, clearToken, post, upload, download, el, empty, table, options, message, date, button, formData, startPage, loadAnnouncements };
})();
