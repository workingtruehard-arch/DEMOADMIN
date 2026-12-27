// GitHub Pages: no server. The same server code runs in this browser tab with your GitHub token.
(() => {
  const REPO = 'workingtruehard-arch/project-database-recipeverse';
  const real = window.fetch.bind(window);
  const json = (d, status = 200) => new Response(JSON.stringify(d), { status, headers: { 'content-type': 'application/json' } });
  const saved = () => JSON.parse(sessionStorage.getItem('rv') || 'null');   // gone when the tab is closed
  const me = s => ({ name: s.name, email: s.name, slot: 1 });
  async function call(path, method = 'GET', body = '') {
    const s = saved();
    const env = { BROWSER: true, GITHUB_REPO: REPO, GITHUB_TOKEN: s.token, ADMIN_USERNAME: s.name, ADMIN_PASSWORD: '-', SESSION_SECRET: '-' };
    const { default: server } = await import(new URL('server.js', document.baseURI));
    return server.fetch({ url: location.origin + path, method, text: async () => body, headers: { get: h => h == 'content-type' ? 'application/json' : null } }, env, {});
  }
  window.fetch = async (path, opt = {}) => {
    if (typeof path != 'string' || !path.startsWith('/api/')) return real(path, opt);
    if (path == '/api/login') {
      const { login, password } = JSON.parse(opt.body);
      const lock = JSON.parse(localStorage.getItem('rv_lock') || 'null');
      const enc = new TextEncoder();
      const key = async salt => crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 310000 },
        await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      let token;
      if (lock) {   // normal login: the password opens the saved token
        if (login != lock.name) return json({ error: 'Username ya password galat hai.' }, 401);
        try { token = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(lock.iv) }, await key(new Uint8Array(lock.salt)), new Uint8Array(lock.data))); }
        catch { return json({ error: 'Username ya password galat hai.' }, 401); }
      } else {      // first time in this browser: this username and password are created now
        if (password.length < 8) return json({ error: 'Naya password kam se kam 8 characters ka rakho.' }, 400);
        token = (prompt('Pehli baar setup: apna GitHub token paste karo') || '').trim();
      }
      const r = await real('https://api.github.com/repos/' + REPO, { headers: { authorization: 'Bearer ' + token } });
      if (!r.ok) {
        if (r.status == 401) localStorage.removeItem('rv_lock');   // expired token: ask again on the next login
        return json({ error: 'GitHub token galat ya expired hai. Dobara login karke sahi token daalo.' }, 400);
      }
      if (!lock) {
        const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
        const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await key(salt), enc.encode(token)));
        localStorage.setItem('rv_lock', JSON.stringify({ name: login, salt: [...salt], iv: [...iv], data: [...data] }));
      }
      sessionStorage.setItem('rv', JSON.stringify({ name: login, token }));
      return json(me(saved()));
    }
    if (path == '/api/logout') { sessionStorage.removeItem('rv'); return json({ ok: true }); }
    if (!saved()) return json({ error: 'Please log in again.' }, 401);
    if (path == '/api/me') return json(me(saved()));
    if (path == '/api/admin/account') return json({ error: 'Password badalne ke liye browser ka site data clear karke dobara setup karo.' }, 400);
    return call(path, opt.method, opt.body);
  };
  // pictures are in a private repo, so load them with the token
  const urls = new Map();
  async function show(img) {
    const p = img.getAttribute('src');
    if (!p?.startsWith('/img/') || !saved()) return;
    if (!urls.has(p)) urls.set(p, call(p).then(async r => r.ok ? URL.createObjectURL(await r.blob()) : ''));
    const u = await urls.get(p);
    if (u && img.getAttribute('src') == p) img.src = u;
  }
  new MutationObserver(() => document.querySelectorAll('img[src^="/img/"]').forEach(show))
    .observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ['src'] });
})();
