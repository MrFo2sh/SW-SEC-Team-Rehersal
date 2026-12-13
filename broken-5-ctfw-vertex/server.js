// server.js — Nimbus (rehearsal, broken-5): a CONNECTED 15-flag team lab. Every step is reachable from a
// link or a documented endpoint — no blind/recursive fuzzing. Home links the API docs; the docs list the
// endpoints; the debug endpoint points at the file service; the file service serves config.js (secrets),
// backup.sql, and the admin_tool ELF whose `strings` reveal the internal token + a service account.
//
// VULNERABLE by default:  node server.js        FIXED: SECURE=1 node server.js

const express = require('express');
const crypto = require('crypto');
const { FLAG_DEFS, loadSql, buildSqlDb, seedUsers } = require('./db');
const { JWT_SECRET, PASSWORD_PEPPER } = require('./config');
const brand = require('./brand');
const { buildElf } = require('./elf');
const ctfw = require('./ctfw-flags');

const SECURE = process.env.SECURE === '1';
const PORT = process.env.PORT || 4000;
const { BRAND, BOOTLINE, TAGLINE, TOKEN_KEY, ACCENT, INTERNAL_TOKEN, SVC, VICTIM, NOTES } = brand;

const app = express();
app.use(ctfw.middleware);
app.use(express.json());

let users = seedUsers();
let SQL = null;
const sqlDBs = new Map();
const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const flag = (req, name) => ctfw.flagFor(req, FLAG_DEFS[name].id, FLAG_DEFS[name].base, FLAG_DEFS[name].dev);
function sqlDbFor(req) {
  const k = req.ctfwStudent || '';
  let db = sqlDBs.get(k);
  if (!db) { if (sqlDBs.size >= 500) { const [ok, od] = sqlDBs.entries().next().value; od.close(); sqlDBs.delete(ok); } db = buildSqlDb(SQL, flag(req, 'F9')); sqlDBs.set(k, db); }
  return db;
}
const findById = (id) => users.find((u) => u.id === id);
const findByUsername = (u) => users.find((x) => x.username === u);
const publicUser = (u) => ({ id: u.id, username: u.username, email: u.email, role: u.role, displayName: u.displayName });

// ---- JWT (HS256; forgeable with the leaked secret) ----
const b64 = (b) => Buffer.from(b).toString('base64url');
const signJwt = (p) => { const d = b64(JSON.stringify({ alg: 'HS256', typ: 'JWT' })) + '.' + b64(JSON.stringify(p)); return d + '.' + crypto.createHmac('sha256', JWT_SECRET).update(d).digest('base64url'); };
function verifyJwt(t) {
  const p = String(t || '').split('.'); if (p.length !== 3) return null;
  const w = crypto.createHmac('sha256', JWT_SECRET).update(p[0] + '.' + p[1]).digest('base64url');
  if (p[2].length !== w.length || !crypto.timingSafeEqual(Buffer.from(p[2]), Buffer.from(w))) return null;
  try { return JSON.parse(Buffer.from(p[1], 'base64url').toString()); } catch { return null; }
}
const bearer = (req) => (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
const authUser = (req) => { const p = verifyJwt(bearer(req)); return p ? { id: Number(p.sub), username: p.username, role: p.role } : null; };
const requireAuth = (req, res) => { const u = authUser(req); if (!u) { res.status(401).json({ error: 'unauthenticated' }); return null; } return u; };
const requireAdmin = (req, res) => { const u = requireAuth(req, res); if (!u) return null; if (u.role !== 'admin') { res.status(403).json({ error: 'admin only' }); return null; } return u; };

// ---- the admin_tool ELF (built once; per-student flag appended at download) ----
function adminToolBase() {
  return buildElf([
    'admin_tool v1.4 (internal build) - do not distribute',
    'performs service health checks against the internal API',
    '# NOTE: authenticate internal calls with the header  X-Internal-Token: <token>',
    '# e.g.  curl -H "X-Internal-Token: <token>" http://<host>/api/internal/metrics',
    'internal endpoint: /api/internal/metrics',
    'internal token   : ' + INTERNAL_TOKEN,
    '# NOTE: the service account below signs in at POST /api/login (full workspace access)',
    'service account  : ' + SVC.username + ':' + SVC.password,
    'usage: admin_tool --status',
  ]);
}
const ELF = adminToolBase();

// ====================== UI ======================
app.get('/', (req, res) => res.type('html').send(`<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${BRAND}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Press+Start+2P&family=VT323&display=swap" rel="stylesheet">
<style>:root{--bg:#eef1e6;--p:#fff;--ink:#15241a;--mut:#4b6b54;--ac:${ACCENT};--b:#15241a}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:var(--bg);color:var(--ink);font:20px/1.45 "VT323",monospace;display:flex;align-items:center;justify-content:center;padding:24px}
.panel{background:var(--p);border:2px solid var(--b);box-shadow:6px 6px 0 var(--b);padding:28px;max-width:520px;width:100%}
.brand{font:16px/1 "Press Start 2P",monospace;color:var(--ac);text-transform:uppercase;display:flex;gap:10px;align-items:center;margin-bottom:16px}
.brand i{width:12px;height:12px;background:var(--ac);display:inline-block;box-shadow:inset -3px -3px 0 rgba(0,0,0,.25)}
h1{font:13px/1.5 "Press Start 2P",monospace;margin:0 0 8px}.mut{color:var(--mut);font-size:17px}
label{display:block;font:9px/1 "Press Start 2P",monospace;color:var(--mut);text-transform:uppercase;margin:16px 0 6px}
input{width:100%;padding:10px 12px;font:20px "VT323",monospace;border:2px solid var(--b);background:var(--bg)}
button{margin-top:18px;padding:12px 18px;font:10px/1 "Press Start 2P",monospace;text-transform:uppercase;border:2px solid var(--b);background:var(--ac);color:#fff;cursor:pointer;box-shadow:3px 3px 0 var(--b)}
a{color:var(--ac)}.note{margin-top:14px;font-size:18px;min-height:1.2em}</style></head>
<body><div class="panel"><div class="brand"><i></i> ${BRAND}</div>
<h1>${TAGLINE}</h1><p class="mut">Sign in to your workspace.</p>
<!-- developers: the REST API is documented at /api-docs -->
<form id="f"><label>Username</label><input name="username" autofocus><label>Password</label><input name="password" type="password">
<button>Sign in</button><div class="note" id="m"></div></form>
<p class="mut" style="margin-top:18px">API reference: <a href="/api-docs">/api-docs</a></p>
<script>var f=document.getElementById('f'),m=document.getElementById('m');
f.addEventListener('submit',function(e){e.preventDefault();m.textContent='...';
fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:f.username.value.trim(),password:f.password.value})})
.then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j}})}).then(function(x){if(x.ok&&x.j.token){localStorage.setItem('${TOKEN_KEY}',x.j.token);m.textContent='Signed in as '+x.j.role+'.'+(x.j.flag?' '+x.j.flag:'');}else{m.textContent='Error: '+((x.j&&x.j.error)||'login failed');}})});</script>
</div></body></html>`));

// ====================== F1: Swagger / API docs (linked from home; lists MANY endpoints) ======================
const ENDPOINTS = [
  { m: 'POST', p: '/api/login', d: 'Authenticate, returns a bearer token', real: 1 },
  { m: 'GET', p: '/api/me', d: 'Current user profile', real: 1 },
  { m: 'GET', p: '/api/users/{id}', d: 'Fetch a user by id', real: 1 },
  { m: 'GET', p: '/api/users', d: 'User endpoint usage', real: 1 },
  { m: 'GET', p: '/api/notes/{id}', d: 'Fetch a note by id (ids start at 101)', real: 1 },
  { m: 'GET', p: '/api/notes', d: 'Note endpoint usage', real: 1 },
  { m: 'GET', p: '/api/debug', d: 'Diagnostics (staging only)', real: 1 },
  { m: 'GET', p: '/api/files', d: 'Internal file service (list / fetch by ?name=)', real: 1 },
  { m: 'GET', p: '/api/admin', d: 'Admin dashboard (admin role)', real: 1 },
  { m: 'GET', p: '/api/admin/activity', d: 'Recent activity log', real: 1 },
  { m: 'GET', p: '/api/admin/search', d: 'Member search ?q= (admin role)', real: 1 },
  { m: 'GET', p: '/api/internal/metrics', d: 'Internal metrics (service token)', real: 1 },
  // decoys — documented but not implemented, so the team has to keep looking
  { m: 'GET', p: '/api/status', d: 'Service status' }, { m: 'GET', p: '/api/version', d: 'Build version' },
  { m: 'GET', p: '/api/profile', d: 'Profile settings' }, { m: 'POST', p: '/api/logout', d: 'End session' },
  { m: 'GET', p: '/api/settings', d: 'Workspace settings' }, { m: 'GET', p: '/api/teams', d: 'List teams' },
  { m: 'GET', p: '/api/projects', d: 'List projects' }, { m: 'GET', p: '/api/reports', d: 'Reports' },
  { m: 'GET', p: '/api/billing', d: 'Billing summary' }, { m: 'GET', p: '/api/webhooks', d: 'Webhooks' },
  { m: 'POST', p: '/api/upload', d: 'Upload a file' }, { m: 'GET', p: '/api/export', d: 'Export data' },
  { m: 'GET', p: '/api/audit', d: 'Audit trail' }, { m: 'GET', p: '/api/health', d: 'Health check' },
];
function apiDocsHtml(req) {
  const rows = ENDPOINTS.map((e) => `<tr><td>${e.m}</td><td><code>${esc(e.p)}</code></td><td>${esc(e.d)}</td></tr>`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><title>${BRAND} API</title>
<style>body{font:16px/1.5 ui-monospace,Consolas,monospace;background:#0b1020;color:#cdd6f4;margin:0;padding:28px}
h1{color:${ACCENT}}table{border-collapse:collapse;width:100%;max-width:900px}td{padding:6px 10px;border-bottom:1px solid #26304a}
code{color:#a6e3a1}.flag{color:#f9e2af;margin:14px 0}</style></head><body>
<h1>${BRAND} REST API — v1</h1>
<p>Internal API reference. ${ENDPOINTS.length} endpoints. ${flag(req, 'F1')}</p>
<p class="flag">// tip: most data endpoints take a bearer token from /api/login</p>
<table><tr><th>Method</th><th>Path</th><th>Description</th></tr>${rows}</table>
<p><a style="color:${ACCENT}" href="/api-docs.json">openapi.json</a></p></body></html>`;
}
app.get('/api-docs', (req, res) => res.type('html').send(apiDocsHtml(req)));
app.get('/api-docs.json', (req, res) => res.json({
  openapi: '3.0.0', info: { title: BRAND + ' API', version: '1.0.0', description: 'Internal REST API. ' + flag(req, 'F1') },
  paths: Object.fromEntries(ENDPOINTS.map((e) => [e.p, { [e.m.toLowerCase()]: { summary: e.d } }])),
}));

// ====================== auth ======================
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') return res.status(400).json({ error: 'username and password required' });
  const user = findByUsername(username);
  if (!user) return res.status(404).json({ error: 'no such user' });          // enumeration (vuln)
  if (user.passwordMd5 !== md5(PASSWORD_PEPPER + password)) return res.status(401).json({ error: 'invalid password' }); // no lockout (vuln)
  const out = { token: signJwt({ sub: user.id, username: user.username, role: user.role }), username: user.username, role: user.role };
  if (user.username === VICTIM.username) out.flag = flag(req, 'F10'); // cracked victim
  if (user.username === SVC.username) out.flag = flag(req, 'F13');    // service account from the binary
  res.json(out);
});
app.get('/api/me', (req, res) => { const u = requireAuth(req, res); if (!u) return; const r = findById(u.id) || {}; res.json({ ...publicUser({ ...r, role: u.role, id: u.id, username: u.username }), flag: flag(req, 'F2') }); });

// F3 IDOR users
app.get('/api/users', (req, res) => res.json({ message: 'Correct format: GET /api/users/:id', example: '/api/users/1' }));
app.get('/api/users/:id', (req, res) => {
  const u = requireAuth(req, res); if (!u) return;
  const id = Number(req.params.id); if (!Number.isInteger(id)) return res.status(400).json({ error: 'invalid id' });
  const t = findById(id); if (!t) return res.status(404).json({ error: 'not found' });
  if (SECURE && id !== u.id && u.role !== 'admin') return res.status(403).json({ error: 'forbidden' });
  const body = publicUser(t); if (!SECURE && id !== u.id) body.flag = flag(req, 'F3'); res.json(body);
});

// F14 IDOR notes
app.get('/api/notes', (req, res) => res.json({ message: 'Correct format: GET /api/notes/:id', example: '/api/notes/101' }));
app.get('/api/notes/:id', (req, res) => {
  const u = requireAuth(req, res); if (!u) return;
  const note = NOTES.find((n) => n.id === Number(req.params.id)); if (!note) return res.status(404).json({ error: 'not found' });
  if (SECURE && note.ownerId !== u.id) return res.status(403).json({ error: 'forbidden' });
  const body = { id: note.id, ownerId: note.ownerId, title: note.title, body: note.body };
  if (!SECURE && note.ownerId !== u.id) body.flag = flag(req, 'F14'); res.json(body);
});

// F4 broken function-level authz
app.get('/api/admin/activity', (req, res) => {
  const u = requireAuth(req, res); if (!u) return;
  if (SECURE && u.role !== 'admin') return res.status(403).json({ error: 'admin only' });
  res.json({ events: [{ ts: '2026-12-01T09:00:00Z', actor: 'nb_admin', action: 'rotated internal token' }], flag: flag(req, 'F4') });
});

// F5 debug (points at the file service)
if (!SECURE) app.get('/api/debug', (req, res) => res.json({ app: BRAND, mode: 'debug', node: process.version, hint: 'file service at /api/files (try ?name=)', flag: flag(req, 'F5') }));

// F6/F7/F11/F15 file service
const FILES = ['config.js', 'backup.sql', 'admin_tool', 'readme.txt'];
app.get('/api/files', (req, res) => {
  if (SECURE) return res.status(404).json({ error: 'not found' });
  const name = req.query.name;
  if (!name) return res.json({ files: FILES, note: 'fetch with ?name=<file>', flag: flag(req, 'F6') }); // F6 index
  if (name === 'config.js') {
    return res.type('text/plain').send(`// ${BRAND} config (DO NOT COMMIT)\n// ${flag(req, 'F7')}\nmodule.exports = {\n`
      + `  // JWT_SECRET signs the HS256 session tokens from POST /api/login (claims: sub, username, role)\n`
      + `  JWT_SECRET: '${JWT_SECRET}',\n`
      + `  // passwords are stored as md5(PASSWORD_PEPPER + password)\n`
      + `  PASSWORD_PEPPER: '${PASSWORD_PEPPER}',\n};\n`
      + `// ops: the admin_tool binary is also in this file service; see /api/files?name=admin_tool\n`);
  }
  if (name === 'backup.sql') {
    return res.type('text/plain').send(`-- ${BRAND} nightly dump\n-- ${flag(req, 'F15')}\nINSERT INTO users VALUES (1,'nb_admin','<redacted>','admin');\n-- hashes are md5(pepper + password); see config.js for the pepper\n`);
  }
  if (name === 'admin_tool') {
    const body = Buffer.concat([ELF, Buffer.from('\n' + flag(req, 'F11') + '\n')]); // F11 via `strings`
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', 'attachment; filename="admin_tool"');
    return res.send(body);
  }
  if (name === 'readme.txt') return res.type('text/plain').send('internal file service. contact ops for access.\n');
  return res.status(404).json({ error: 'no such file' });
});

// F8 admin (forge)
app.get('/api/admin', (req, res) => { const u = requireAdmin(req, res); if (!u) return; res.json({ ok: true, message: 'admin dashboard', flag: flag(req, 'F8') }); });
app.get('/api/admin/users', (req, res) => { const u = requireAdmin(req, res); if (!u) return; res.json({ users: users.map(publicUser) }); });

// F9 SQLi
app.get('/api/admin/search', (req, res) => {
  const u = requireAdmin(req, res); if (!u) return;
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  if (SECURE) {
    try { const st = sqlDbFor(req).prepare("SELECT id, username, display_name, email FROM users WHERE (username || ' ' || display_name) LIKE $q"); st.bind({ $q: '%' + q + '%' }); const r = []; while (st.step()) r.push(st.getAsObject()); st.free(); return res.json({ results: r }); } catch { return res.status(400).json({ error: 'search failed' }); }
  }
  const sql = "SELECT id, username, display_name, email FROM users WHERE (username || ' ' || display_name) LIKE '%" + q + "%'";
  try { const out = sqlDbFor(req).exec(sql); const r = out.length ? out[0].values.map((row) => { const o = {}; out[0].columns.forEach((c, i) => { o[c] = row[i]; }); return o; }) : []; res.json({ results: r }); } catch { res.status(500).json({ error: 'search failed' }); }
});

// F12 internal metrics (token from the binary)
app.get('/api/internal/metrics', (req, res) => {
  const tok = req.headers['x-internal-token'];
  if (tok !== INTERNAL_TOKEN) return res.status(401).json({ error: 'invalid or missing X-Internal-Token' });
  res.json({ uptime: Math.round(process.uptime()), requests: 1337, flag: flag(req, 'F12') });
});

app.use((req, res) => res.status(501).json({ error: 'not implemented' }));

(async () => {
  SQL = await loadSql();
  app.listen(PORT, () => {
    console.log('========================================');
    console.log('  ' + BRAND + ' (rehearsal)  //  mode: ' + (SECURE ? 'SECURE' : 'VULNERABLE'));
    console.log('  http://localhost:' + PORT + '   (15 flags)');
    console.log('  Flags: ' + (ctfw.enabled ? 'per student (CTF Watch key set)' : 'dev (no CTFW_FLAG_KEY)'));
    console.log('========================================');
  });
})();
