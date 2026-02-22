import express from 'express';
import crypto from 'node:crypto';

import { openDb, insertCapture, getCapture, listCaptures, deleteCapture, purgeOlderThan } from './db.js';
import { authMiddleware, setSessionCookie, clearSessionCookie } from './auth.js';

const PORT = process.env.PORT || '8080';
const DATABASE_PATH = process.env.DATABASE_PATH || './data/webhookvault.db';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const RETENTION_DAYS = Number(process.env.RETENTION_DAYS || '30');

const db = openDb(DATABASE_PATH);

// best-effort retention purge on boot
if (Number.isFinite(RETENTION_DAYS) && RETENTION_DAYS > 0) {
  const cutoff = new Date(Date.now() - RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const n = purgeOlderThan(db, cutoff);
  if (n) console.log(`Purged ${n} capture(s) older than ${cutoff}`);
}

const app = express();
app.set('view engine', 'ejs');
app.set('views', new URL('./views', import.meta.url).pathname);

app.get('/healthz', (_req, res) => res.status(200).send('ok'));

// Ingest: raw body up to 1MB
app.post('/i/:token',
  express.raw({ type: '*/*', limit: '1mb' }),
  (req, res) => {
    const token = (req.params.token || '').trim();
    if (!token || token.includes('/')) return res.status(400).send('missing token');

    const headers = { ...req.headers };
    // drop cookies just in case someone forwards them
    delete headers.cookie;

    const c = {
      token,
      method: req.method,
      path: req.path,
      query: req.url.includes('?') ? req.url.split('?')[1] : '',
      remote_addr: req.headers['x-forwarded-for'] || req.socket.remoteAddress || '',
      user_agent: req.headers['user-agent'] || '',
      headers_json: JSON.stringify(headers, null, 0),
      body: req.body || Buffer.from(''),
      created_at: new Date().toISOString()
    };

    const id = insertCapture(db, c);
    res.json({ ok: true, id });
  }
);

app.use(authMiddleware(ADMIN_PASSWORD));

app.get('/login', express.urlencoded({ extended: false }), (req, res) => {
  if (!ADMIN_PASSWORD) return res.redirect('/');
  res.render('login', { error: '' });
});

app.post('/login', express.urlencoded({ extended: false }), (req, res) => {
  if (!ADMIN_PASSWORD) return res.redirect('/');

  const pw = req.body.password || '';
  const ok = crypto.timingSafeEqual(
    Buffer.from(sha(pw)),
    Buffer.from(sha(ADMIN_PASSWORD))
  );
  if (!ok) return res.status(401).render('login', { error: 'Wrong password' });

  const secure = (req.headers['x-forwarded-proto'] || '').toString().toLowerCase() === 'https';
  setSessionCookie(res, ADMIN_PASSWORD, { secure });
  return res.redirect('/');
});

app.get('/logout', (req, res) => {
  clearSessionCookie(res);
  res.redirect('/login');
});

app.get('/', (req, res) => {
  res.render('index', { adminEnabled: Boolean(ADMIN_PASSWORD), retentionDays: RETENTION_DAYS });
});

app.post('/api/purge', express.json({ limit: '5kb' }), (req, res) => {
  const days = Number(req.body?.days || RETENTION_DAYS);
  if (!Number.isFinite(days) || days <= 0) return res.status(400).send('bad days');
  const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
  const n = purgeOlderThan(db, cutoff);
  res.json({ ok: true, purged: n, cutoff });
});

app.get('/api/captures', (req, res) => {
  const q = (req.query.q || '').toString().trim();
  const token = (req.query.token || '').toString().trim();
  const limit = (req.query.limit || '100').toString();
  const rows = listCaptures(db, { q, token, limit });
  res.json(rows);
});

app.get('/capture/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).send('bad id');
  const c = getCapture(db, id);
  if (!c) return res.status(404).send('not found');

  const bodyText = bufferToUtf8(c.body);
  res.render('capture', {
    c: {
      ...c,
      body_text: bodyText,
      curl: buildCurl({ token: c.token, headers_json: c.headers_json, body_text: bodyText })
    },
    adminEnabled: Boolean(ADMIN_PASSWORD)
  });
});

app.post('/api/replay/:id', express.json({ limit: '50kb' }), async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).send('bad id');

  const to = (req.body?.to || '').toString().trim();
  const headerOverride = (req.body?.header || '').toString().trim();
  if (!to || !(to.startsWith('http://') || to.startsWith('https://'))) {
    return res.status(400).send("missing/invalid 'to' url");
  }

  const c = getCapture(db, id);
  if (!c) return res.status(404).send('not found');

  const headers = JSON.parse(c.headers_json || '{}');
  // strip hop-by-hop headers
  for (const k of ['host','content-length','connection','accept-encoding']) delete headers[k];

  if (headerOverride) {
    const idx = headerOverride.indexOf(':');
    if (idx === -1) return res.status(400).send('invalid header override; use "Header: value"');
    const key = headerOverride.slice(0, idx).trim();
    const val = headerOverride.slice(idx + 1).trim();
    headers[key] = val;
  }

  try {
    const resp = await fetch(to, {
      method: c.method,
      headers,
      body: c.body
    });
    const text = await resp.text();
    res.json({ ok: true, status: resp.status, body: text.slice(0, 50_000) });
  } catch (e) {
    res.status(502).json({ ok: false, error: String(e?.message || e) });
  }
});

app.post('/api/delete/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).send('bad id');
  const changes = deleteCapture(db, id);
  res.json({ ok: true, deleted: changes });
});

app.get('/api/export/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).send('bad id');
  const c = getCapture(db, id);
  if (!c) return res.status(404).send('not found');

  const payload = {
    id: c.id,
    token: c.token,
    method: c.method,
    path: c.path,
    query: c.query,
    remote_addr: c.remote_addr,
    user_agent: c.user_agent,
    headers: JSON.parse(c.headers_json || '{}'),
    body_base64: Buffer.from(c.body || Buffer.from('')).toString('base64'),
    created_at: c.created_at
  };

  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="capture-${id}.json"`);
  res.send(JSON.stringify(payload, null, 2));
});

app.listen(Number(PORT), () => {
  console.log(`Webhook Vault listening on :${PORT} (db=${DATABASE_PATH})`);
});

function sha(s) {
  return crypto.createHash('sha256').update(String(s)).digest('hex');
}

function bufferToUtf8(buf) {
  try {
    return Buffer.from(buf || Buffer.from('')).toString('utf8');
  } catch {
    return '';
  }
}

function buildCurl({ token, headers_json, body_text }) {
  let headers;
  try { headers = JSON.parse(headers_json || '{}'); } catch { headers = {}; }

  const lines = [`curl -X POST http://localhost:8080/i/${token} \\`];
  for (const [k, v] of Object.entries(headers)) {
    const key = String(k);
    if (['host','content-length','connection'].includes(key.toLowerCase())) continue;
    if (key.toLowerCase() === 'user-agent') continue;
    lines.push(`  -H '${key}: ${String(v)}' \\`);
  }
  const payload = (body_text || '').replace(/'/g, "'\\''");
  lines.push(`  --data-raw '${payload}'`);
  return lines.join('\n');
}
