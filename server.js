// Recipeverse backend: GitHub repo = database. Token and passwords stay on the server only.
const enc = new TextEncoder(), dec = new TextDecoder();
const FILES = { content: 'data/content.json', users: 'data/users.json', purchases: 'data/purchases.json', admin: 'data/admin.json' };
const TYPES = { jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif' };
const SESSION_HOURS = 12, MAX_IMAGE = 1024 * 1024, MAX_CONTENT = 8 * 1024 * 1024;

const cache = new Map();   // path -> {bytes, sha, etag, at}
const fails = new Map();   // ip -> {n, until}

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers } });

const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const b64 = bytes => { let s = ''; for (let i = 0; i < bytes.length; i += 32768) s += String.fromCharCode(...bytes.subarray(i, i + 32768)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const sha256 = async s => hex(await crypto.subtle.digest('SHA-256', typeof s == 'string' ? enc.encode(s) : s));
// same id git gives a file, so one raw download is enough to know the version
async function blobSha(bytes) { const head = enc.encode(`blob ${bytes.length}\0`), all = new Uint8Array(head.length + bytes.length); all.set(head); all.set(bytes, head.length); return hex(await crypto.subtle.digest('SHA-1', all)); }

/* ---------- GitHub ---------- */
function gh(env, path, init = {}) {
  const base = env.GITHUB_API || 'https://api.github.com';
  return fetch(`${base}/repos/${env.GITHUB_REPO}${path}`, { cache: 'no-store', ...init, headers: { authorization: `Bearer ${env.GITHUB_TOKEN}`, accept: 'application/vnd.github+json', 'user-agent': 'recipeverse-admin', 'x-github-api-version': '2022-11-28', ...init.headers } });
}
const ref = env => env.GITHUB_BRANCH ? `?ref=${encodeURIComponent(env.GITHUB_BRANCH)}` : '';
function ghFail(r) {
  if (r.status == 401) return new HttpError(502, 'GitHub token is wrong or expired.');
  if (r.status == 403 || r.status == 429) return new HttpError(503, 'GitHub limit reached or token has no permission. Try again after some time.');
  return new HttpError(502, 'GitHub error ' + r.status);
}
// returns {bytes, sha} or null. maxAge (seconds) > 0 allows the in-memory copy.
async function readFile(env, path, maxAge = 0) {
  const old = cache.get(path);
  if (old && maxAge && Date.now() - old.at < maxAge * 1000) return old;
  const headers = { accept: 'application/vnd.github.raw+json' };
  if (old?.etag) headers['if-none-match'] = old.etag;   // 304 answers do not use the rate limit
  const r = await gh(env, `/contents/${path}${ref(env)}`, { headers });
  if (r.status == 304 && old) { old.at = Date.now(); return old; }
  if (r.status == 404) { cache.delete(path); return null; }
  if (!r.ok) throw ghFail(r);
  const bytes = new Uint8Array(await r.arrayBuffer());
  const file = { bytes, sha: await blobSha(bytes), etag: r.headers.get('etag'), at: Date.now() };
  cache.set(path, file);
  return file;
}
async function writeFile(env, path, bytes, sha, message) {
  const body = { message, content: b64(bytes) };
  if (sha) body.sha = sha;
  if (env.GITHUB_BRANCH) body.branch = env.GITHUB_BRANCH;
  const r = await gh(env, `/contents/${path}`, { method: 'PUT', body: JSON.stringify(body) });
  if (r.status == 409 || r.status == 422) { cache.delete(path); throw new HttpError(409, 'Data was changed somewhere else.'); }
  if (!r.ok) throw ghFail(r);
  const out = await r.json();
  cache.set(path, { bytes, sha: out.content.sha, etag: null, at: Date.now() });
  return out.content.sha;
}
async function readJson(env, path, fallback, maxAge = 0) {
  const f = await readFile(env, path, maxAge);
  if (!f) return { data: fallback, sha: null };
  try { return { data: JSON.parse(dec.decode(f.bytes)), sha: f.sha }; }
  catch { throw new HttpError(500, path + ' in the repo is not valid JSON.'); }
}
const writeJson = (env, path, data, sha, msg) => writeFile(env, path, enc.encode(JSON.stringify(data)), sha, msg);
let publicCopy = { sha: null, body: '' };   // built once per version, then reused for every user

/* ---------- admin account and sessions ---------- */
async function hmac(env, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(env.SESSION_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
async function passHash(env, pass, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(await hmac(env, 'pw:' + pass)), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 10000 }, k, 256));
}
const aesKey = async env => crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc.encode('admin-file:' + env.SESSION_SECRET)), 'AES-GCM', false, ['encrypt', 'decrypt']);
// Two admins: slot 1 uses ADMIN_*, slot 2 (optional) uses ADMIN2_*.
// An account saved from Settings is stored encrypted. Without it, the secrets are used.
const slots = env => env.ADMIN2_USERNAME && env.ADMIN2_PASSWORD ? [1, 2] : [1];
const adminFile = slot => slot == 1 ? FILES.admin : 'data/admin2.json';
async function account(env, slot, maxAge = 30) {
  const login = slot == 1 ? env.ADMIN_USERNAME : env.ADMIN2_USERNAME, password = slot == 1 ? env.ADMIN_PASSWORD : env.ADMIN2_PASSWORD;
  const { data, sha } = await readJson(env, adminFile(slot), null, maxAge);
  if (!data) return { slot, name: login, login, password, version: 'env-' + (await hmac(env, `v:${login}:${password}`)).slice(0, 16), sha, fromEnv: true };
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(data.iv) }, await aesKey(env), unb64(data.data));
    return { ...JSON.parse(dec.decode(plain)), slot, sha };
  } catch { throw new HttpError(500, adminFile(slot) + ' cannot be read with this SESSION_SECRET. Delete that file to go back to the first login.'); }
}
const passOk = async (env, a, pass) => a.fromEnv ? (await hmac(env, 'c:' + pass)) === (await hmac(env, 'c:' + a.password)) : (await passHash(env, pass, a.salt)) === a.hash;
async function cookieFor(env, req, a) {
  const body = btoa(JSON.stringify({ u: a.slot, v: a.version, e: Date.now() + SESSION_HOURS * 3600e3 }));
  return setCookie(req, `${body}.${await hmac(env, 's:' + body)}`, SESSION_HOURS * 3600);
}
const setCookie = (req, val, age) => `rv_s=${val}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${new URL(req.url).protocol == 'https:' ? '; Secure' : ''}`;
async function requireAdmin(env, req) {
  if (env.BROWSER) return { slot: 1, name: env.ADMIN_USERNAME, login: env.ADMIN_USERNAME };   // GitHub checks the token
  const [body, sig] = (req.headers.get('cookie')?.match(/(?:^|; )rv_s=([^;]+)/)?.[1] || '').split('.');
  if (body && sig && sig === await hmac(env, 's:' + body)) {
    const s = JSON.parse(atob(body));
    if (s.e > Date.now() && slots(env).includes(s.u)) {
      const a = await account(env, s.u);
      if (s.v === a.version) return a;
    }
  }
  throw new HttpError(401, 'Please log in again.');
}
const view = a => ({ name: a.name, email: a.login, slot: a.slot });

// optional: Telegram alert to the owner
function alertOwner(env, ctx, text) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
  const p = fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text }) }).catch(() => {});
  ctx?.waitUntil?.(p);
}

async function bodyJson(req, max) {
  if (!req.headers.get('content-type')?.startsWith('application/json')) throw new HttpError(415, 'JSON only.');
  const text = await req.text();
  if (text.length > max) throw new HttpError(413, 'Data is too big.');
  try { return JSON.parse(text); } catch { throw new HttpError(400, 'Bad request.'); }
}
// pictures that were in the old content and are not used any more are deleted from the repo
async function removeUnused(env, before, after) {
  for (const name of new Set(before.match(/[a-f0-9]{64}\.(jpg|png|webp|gif)/g))) {
    if (after.includes(name)) continue;
    const path = 'images/' + name;
    try {
      const f = await readFile(env, path);
      if (!f) continue;
      const body = { message: 'admin: image removed', sha: f.sha };
      if (env.GITHUB_BRANCH) body.branch = env.GITHUB_BRANCH;
      const r = await gh(env, `/contents/${path}`, { method: 'DELETE', body: JSON.stringify(body) });
      if (r.ok) cache.delete(path);
    } catch (e) { console.warn('Image not removed: ' + path, e); }   // the content is already saved
  }
}
function checkContent(c) {
  const arr = k => Array.isArray(c?.[k]);
  if (!['recipes', 'cats', 'cuisines', 'lessons'].every(arr)) throw new HttpError(400, 'Content is incomplete.');
}
// what the user app may see without logging in: paid recipes stay locked
function publicContent(c) {
  const { log, blocked, recipes = [], ...rest } = c;
  return { ...rest, recipes: recipes.map(r => { if (!(+r.price > 0)) return r; const { ing, steps, tips, info, yt, ...card } = r; return { ...card, locked: true }; }) };
}
function imageType(b) {
  if (b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff) return 'jpg';
  if (b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4e && b[3] == 0x47) return 'png';
  if (b[0] == 0x47 && b[1] == 0x49 && b[2] == 0x46) return 'gif';
  if (dec.decode(b.subarray(0, 4)) == 'RIFF' && dec.decode(b.subarray(8, 12)) == 'WEBP') return 'webp';
}

async function api(req, env, ctx, url) {
  const route = req.method + ' ' + url.pathname;
  const img = url.pathname.match(/^\/img\/([a-f0-9]{64})\.(jpg|png|webp|gif)$/);
  if (img && req.method == 'GET') {
    const edge = globalThis.caches?.default;
    const hit = await edge?.match(req);
    if (hit) return hit;
    const f = await readFile(env, `images/${img[1]}.${img[2]}`, 86400);
    if (!f) return new Response('Not found', { status: 404 });
    const res = new Response(f.bytes, { headers: { 'content-type': TYPES[img[2]], 'cache-control': 'public, max-age=31536000, immutable', 'x-content-type-options': 'nosniff' } });
    if (edge) ctx?.waitUntil?.(edge.put(req, res.clone()));
    return res;
  }
  if (route == 'GET /api/public/content') {
    const f = await readFile(env, FILES.content, 60);
    if (!f) return json({ error: 'No content yet.' }, 404);
    const headers = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'public, max-age=60', etag: `"${f.sha}"`, 'access-control-allow-origin': '*' };
    if (req.headers.get('if-none-match') == headers.etag) return new Response(null, { status: 304, headers });
    if (publicCopy.sha != f.sha) publicCopy = { sha: f.sha, body: JSON.stringify(publicContent(JSON.parse(dec.decode(f.bytes)))) };
    return new Response(publicCopy.body, { headers });
  }

  // everything that changes something must come from our own page
  if (req.method != 'GET') {
    const origin = req.headers.get('origin');
    if (origin && new URL(origin).host != url.host) throw new HttpError(403, 'Not allowed.');
  }

  if (route == 'POST /api/login') {
    const ip = req.headers.get('cf-connecting-ip') || 'local';
    const f = fails.get(ip) || { n: 0, until: 0 };
    if (Date.now() < f.until) throw new HttpError(429, 'Too many attempts. Wait 15 minutes.');
    if (env.LOGIN_LIMIT && !(await env.LOGIN_LIMIT.limit({ key: ip })).success) throw new HttpError(429, 'Too many attempts. Wait 1 minute.');
    const { login = '', password = '' } = await bodyJson(req, 2000);
    let a, ok = false;
    for (const slot of slots(env)) {
      const x = await account(env, slot, 5);
      if (String(login).trim().toLowerCase() === String(x.login).toLowerCase() && await passOk(env, x, String(password))) { a = x; ok = true; break; }
    }
    if (!ok) {
      f.n++;
      if (f.n >= 8) { f.until = Date.now() + 15 * 60e3; f.n = 0; alertOwner(env, ctx, `Recipeverse: many wrong admin logins from ${ip}`); }
      if (fails.size > 5000) fails.clear();
      fails.set(ip, f);
      throw new HttpError(401, 'Wrong email or password.');
    }
    fails.delete(ip);
    alertOwner(env, ctx, `Recipeverse: admin logged in (${ip})`);
    return json(view(a), 200, { 'set-cookie': await cookieFor(env, req, a) });
  }
  if (route == 'POST /api/logout') return json({ ok: true }, 200, { 'set-cookie': setCookie(req, '', 0) });

  const admin = await requireAdmin(env, req);
  if (route == 'GET /api/me') return json(view(admin));
  if (route == 'GET /api/admin/data') {
    const [content, users, purchases, repo] = await Promise.all([
      readJson(env, FILES.content, null), readJson(env, FILES.users, []), readJson(env, FILES.purchases, []),
      gh(env, '').then(r => { if (!r.ok) throw ghFail(r); return r.json(); }),
    ]);
    // never send password data of users to the browser
    const safeUsers = users.data.map(u => Object.fromEntries(Object.entries(u).filter(([k]) => !/pass|^pw|^salt|^hash|pin|otp|token|secret/i.test(k))));
    return json({ content: content.data, version: content.sha, users: safeUsers, purchases: purchases.data, publicRepo: repo.private === false });
  }
  if (route == 'PUT /api/admin/content') {
    const { content, version } = await bodyJson(req, MAX_CONTENT);
    checkContent(content);
    const current = await readFile(env, FILES.content);
    if ((current?.sha || null) !== (version || null)) throw new HttpError(409, 'Data was changed somewhere else.');
    const msg = String(content.log?.[0]?.m || 'Content updated').slice(0, 100);
    const before = current ? dec.decode(current.bytes) : '';
    const saved = await writeJson(env, FILES.content, content, version, 'admin: ' + msg);
    await removeUnused(env, before, JSON.stringify(content));
    return json({ version: saved });
  }
  if (route == 'POST /api/admin/image') {
    const { dataUrl = '' } = await bodyJson(req, MAX_IMAGE * 1.4);
    const m = String(dataUrl).match(/^data:image\/[a-z]+;base64,([A-Za-z0-9+/=]+)$/);
    if (!m) throw new HttpError(400, 'This is not an image.');
    const bytes = unb64(m[1]), ext = imageType(bytes);
    if (!ext || bytes.length > MAX_IMAGE) throw new HttpError(400, 'Use a JPG, PNG, WebP or GIF under 1 MB.');
    const name = `${await sha256(bytes)}.${ext}`;
    if (!await readFile(env, 'images/' + name)) await writeFile(env, 'images/' + name, bytes, null, 'admin: image added');
    return json({ url: '/img/' + name });
  }
  if (route == 'PUT /api/admin/users') {   // used by Backup > Import
    const { users } = await bodyJson(req, MAX_CONTENT);
    if (!Array.isArray(users) || !users.every(u => u && (u.id || u.email || u.phone))) throw new HttpError(400, 'User list is not valid.');
    const current = await readJson(env, FILES.users, []);
    const id = u => String(u.id || u.email || u.phone);
    const map = new Map(current.data.map(u => [id(u), u]));
    users.forEach(u => map.set(id(u), { ...map.get(id(u)), ...u }));   // keeps stored password hashes
    await writeJson(env, FILES.users, [...map.values()], current.sha, 'admin: users imported');
    return json({ ok: true });
  }
  if (route == 'PUT /api/admin/account') {
    const d = await bodyJson(req, 2000);
    const a = await account(env, admin.slot, 0);
    const name = String(d.name || '').trim(), login = String(d.email || '').trim().toLowerCase(), pw = String(d.pw || ''), old = String(d.old || '');
    if (!await passOk(env, a, old)) throw new HttpError(400, 'Current password is wrong.');
    if (name.length < 2 || name.length > 60) throw new HttpError(400, 'Enter your name.');
    if (!/^([^\s@]+@[^\s@]+\.[^\s@]{2,}|[a-z0-9_.]{3,30})$/.test(login)) throw new HttpError(400, 'Enter a valid email or username.');
    if (pw && !(pw.length >= 8 && /[A-Za-z]/.test(pw) && /\d/.test(pw))) throw new HttpError(400, 'Use 8+ characters with a letter and a number.');
    for (const slot of slots(env)) if (slot != admin.slot && (await account(env, slot, 0)).login.toLowerCase() === login) throw new HttpError(400, 'The other admin already uses this username.');
    const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
    const next = { name, login, salt, hash: await passHash(env, pw || old, salt), version: crypto.randomUUID() };
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(env), enc.encode(JSON.stringify(next))));
    await writeJson(env, adminFile(admin.slot), { iv: b64(iv), data: b64(data) }, a.sha, 'admin: account updated');
    return json(view({ ...next, slot: admin.slot }), 200, { 'set-cookie': await cookieFor(env, req, { ...next, slot: admin.slot }) });
  }
  throw new HttpError(404, 'Not found.');
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/') && !url.pathname.startsWith('/img/')) return env.ASSETS ? env.ASSETS.fetch(req) : new Response('Not found', { status: 404 });
    try {
      const missing = ['GITHUB_TOKEN', 'GITHUB_REPO', 'ADMIN_USERNAME', 'ADMIN_PASSWORD', 'SESSION_SECRET'].filter(k => !env[k]);
      if (missing.length) throw new HttpError(500, 'Server setup is incomplete: ' + missing.join(', '));
      return await api(req, env, ctx, url);
    } catch (e) {
      if (!(e instanceof HttpError)) console.error(e);
      return json({ error: e instanceof HttpError ? e.message : 'Server error.' }, e.status || 500);
    }
  },
};
