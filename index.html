// Cloudflare Worker for the gphotos clone.
// The worker never sees your password: it gets SHA-256(password) as hex, uses it
// to AES-GCM-decrypt the PAT stored in <user>/gphotos/vault.json, and proxies to GitHub.
//
// Routes
//   POST /login        verify credentials, return the vault salt
//   /gh/<path>         GitHub REST API (api.github.com), restricted to <user>/gphotos (plus GET /gh/rate_limit)
//   /up/<path>         GitHub upload host (uploads.github.com), restricted to <user>/gphotos
//   GET /dl/<tag>/<name>  public release-asset download (no token, no REST API quota)
const CORS = {
  'Access-Control-Allow-Origin': '*', // set to your site origin once deployed
  'Access-Control-Allow-Headers': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
};
const R = (body, status = 200, h = {}) => new Response(body, { status, headers: { ...CORS, ...h } });

async function getToken(user, keyHex) {
  if (!/^[\w-]{1,39}$/.test(user) || !/^[0-9a-f]{64}$/.test(keyHex)) throw 0;
  // the query string rotates every 30s so a replaced token is picked up quickly (raw.githubusercontent caches per URL)
  const r = await fetch(`https://raw.githubusercontent.com/${user}/gphotos/HEAD/vault.json?v=${Math.floor(Date.now() / 30000)}`, { cf: { cacheTtl: 30 } });
  if (!r.ok) throw 0;
  const v = await r.json();
  const key = await crypto.subtle.importKey('raw', Uint8Array.from(keyHex.match(/../g), (h) => parseInt(h, 16)), 'AES-GCM', false, ['decrypt']);
  const b = Uint8Array.from(atob(v.tok), (c) => c.charCodeAt(0));
  const t = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, key, b.slice(12));
  return { token: new TextDecoder().decode(t), salt: v.salt };
}

// Share tickets: sealed with env.SHARE_SECRET, so the worker stores nothing and can still enforce expiry.
const enc = new TextEncoder();
async function ticketKey(env) {
  if (!env.SHARE_SECRET || env.SHARE_SECRET.length < 32) throw new Error('SHARE_SECRET missing');
  return crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc.encode(env.SHARE_SECRET)), 'AES-GCM', false, ['encrypt', 'decrypt']);
}
const toB64u = (u) => btoa(String.fromCharCode(...u)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64u = (t) => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return R(null, 204);
    const url = new URL(req.url);
    // public: open a share ticket (refused after expiry)
    if (url.pathname === '/open' && req.method === 'POST') {
      try {
        const b = fromB64u((await req.text()).slice(0, 2000));
        const p = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, await ticketKey(env), b.slice(12));
        const t = JSON.parse(new TextDecoder().decode(p));
        if (!(Date.now() < t.e)) return R('expired', 410);
        return R(JSON.stringify(t), 200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      } catch { return R('bad link', 400); }
    }
    // public: share manifests and encrypted drive chunks only (the repo is public anyway)
    const sh = url.pathname.match(/^\/s\/([\w-]{1,39})\/([sd][0-9a-f]{16})\/(m|c\d{1,4})$/);
    if (sh && req.method === 'GET') {
      const up = await fetch(`https://github.com/${sh[1]}/gphotos/releases/download/${sh[2]}/${sh[3]}`, { headers: { 'User-Agent': 'gphotos-worker' } });
      return R(up.ok ? up.body : null, up.status, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' });
    }

    const user = req.headers.get('X-User') || '', keyHex = req.headers.get('X-Key') || '';
    let auth;
    try { auth = await getToken(user, keyHex); } catch { return R('unauthorized', 401); }
    if (url.pathname === '/login') {
      // also verify the decrypted token actually works
      const me = await fetch('https://api.github.com/user', { headers: { Authorization: 'Bearer ' + auth.token, 'User-Agent': 'gphotos-worker' } });
      return me.ok ? R(JSON.stringify({ salt: auth.salt }), 200, { 'Content-Type': 'application/json' }) : R('bad token', 401);
    }

    if (url.pathname === '/mint' && req.method === 'POST') {
      try {
        const { h, s, e, m } = await req.json();
        if (!(e > Date.now() && e <= Date.now() + 31 * 86400000)) return R('bad expiry', 400);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await ticketKey(env), enc.encode(JSON.stringify({ h, s, e, m }))));
        return R(toB64u(new Uint8Array([...iv, ...ct])));
      } catch { return R('cannot mint', 500); }
    }

    // Public release downloads. Everything in the repo is encrypted client-side, and the repo is public,
    // so no token is sent. Downloads from github.com do not count against the REST API rate limit.
    const dl = url.pathname.match(/^\/dl\/([\w.-]{1,100})\/([\w.-]{1,100})$/);
    if (dl) {
      if (req.method !== 'GET') return R('method not allowed', 405);
      const up = await fetch(`https://github.com/${user}/gphotos/releases/download/${dl[1]}/${dl[2]}`, {
        headers: { 'User-Agent': 'gphotos-worker' },
        redirect: 'follow',
      });
      if (!up.ok) return R(null, up.status);
      // asset names are unique per upload, so the bytes behind a URL never change
      return R(up.body, 200, {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': 'private, max-age=31536000, immutable',
      });
    }

    const m = url.pathname.match(/^\/(gh|up)\/(.*)$/);
    if (!m) return R('not found', 404);
    const target = new URL(`https://${m[1] === 'gh' ? 'api.github.com' : 'uploads.github.com'}/${m[2]}${url.search}`);
    const base = `/repos/${user.toLowerCase()}/gphotos`;
    const pl = target.pathname.toLowerCase();
    const rate = m[1] === 'gh' && m[2] === 'rate_limit' && req.method === 'GET'; // free quota lookup
    if (!rate && pl !== base && !pl.startsWith(base + '/')) return R('forbidden', 403); // only the gphotos repo
    const isAsset = req.headers.get('Accept') === 'application/octet-stream';
    const headers = new Headers({
      Authorization: 'Bearer ' + auth.token,
      'User-Agent': 'gphotos-worker',
      Accept: req.headers.get('Accept') || 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    });
    if (req.headers.get('Content-Type')) headers.set('Content-Type', req.headers.get('Content-Type'));
    const hasBody = !['GET', 'HEAD', 'DELETE'].includes(req.method);
    const up = await fetch(target, { method: req.method, headers, body: hasBody ? await req.arrayBuffer() : undefined, redirect: 'follow' });
    return R(up.status === 204 ? null : up.body, up.status, {
      'Content-Type': up.headers.get('Content-Type') || 'application/json',
      ...(isAsset && up.ok ? { 'Cache-Control': 'private, max-age=31536000, immutable' } : {}),
    });
  },
};
