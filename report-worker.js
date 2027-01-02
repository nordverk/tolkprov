// Shared anonymous issue-report inbox for Tolkprov, Tolk-ovning and Svenska-ovning
// (one Cloudflare Worker + one KV namespace, free tier).
// One protocol for all three apps: clients set
//   REPORT_ENDPOINT = 'https://nordverk-reports.<sub>.workers.dev/reports'
// POST /reports {app, website:'', note?, reports:[{type,itemId,title,...}]}
//   -> 201 {ok,id,withdrawToken,receivedAt} (id/token generated here;
//      any client-supplied reportId/clientToken is ignored, never stored)
// POST /reports/<id>/withdraw {withdrawToken} -> marks withdrawn.
// Only the SHA-256 hash of withdrawToken is stored.
// Bindings/secrets expected:
//   REPORTS        KV namespace binding
//   ADMIN_SECRET   secret, required to read/delete reports
//   TURNSTILE_SECRET (optional) secret; if set, payload.turnstileToken is verified
// Keep the Cloudflare account on the Free plan. Do not upgrade to Paid:
// quota exhaustion should fail closed (429/503), never create overage charges.
const ALLOWED_ORIGIN = 'https://nordverk.github.io';
const MAX_BYTES = 16384;
const MAX_REPORTS = 50;
const DAILY_LIMIT_PER_IP_HASH = 20;

function cors(extra = {}) {
  return {
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'POST, GET, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    ...extra,
  };
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: cors({ 'Content-Type': 'application/json; charset=utf-8' }),
  });
}
function clean(value, max) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max);
}
async function sha256(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function rateLimit(request, env) {
  // Store only a daily counter keyed by a hash; never store the raw IP in report data.
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const day = new Date().toISOString().slice(0, 10);
  const key = `rate:${day}:${await sha256(ip)}`;
  const count = Number(await env.REPORTS.get(key)) || 0;
  if (count >= DAILY_LIMIT_PER_IP_HASH) return false;
  await env.REPORTS.put(key, String(count + 1), { expirationTtl: 172800 });
  return true;
}
async function verifyTurnstile(token, env) {
  if (!env.TURNSTILE_SECRET) return true;
  if (!token) return false;
  const body = new FormData();
  body.set('secret', env.TURNSTILE_SECRET);
  body.set('response', token);
  const result = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    body,
  });
  const data = await result.json().catch(() => ({}));
  return data.success === true;
}
const REPORT_TYPES = ['terminology', 'realia', 'dialogue', 'audio-hiss',
  'audio', 'content', 'bug', 'swedish', 'other'];
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function requireAdmin(request, env) {
  return Boolean(env.ADMIN_SECRET) &&
    request.headers.get('Authorization') === `Bearer ${env.ADMIN_SECRET}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.length > 1) url.pathname = url.pathname.replace(/\/+$/, '');
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors() });
    if (!env.REPORTS) return json({ error: 'REPORTS KV binding is not configured' }, 503);
    if (request.method === 'GET' && url.pathname === '/') {
      return json({ ok: true, service: 'nordverk-reports' });
    }

    if (request.method === 'POST' && url.pathname === '/reports') {
      const length = Number(request.headers.get('Content-Length')) || 0;
      if (length > MAX_BYTES) return json({ error: 'Payload too large' }, 413);
      const text = await request.text();
      if (new TextEncoder().encode(text).length > MAX_BYTES) {
        return json({ error: 'Payload too large' }, 413);
      }
      let payload;
      try { payload = JSON.parse(text); } catch { return json({ error: 'Invalid JSON' }, 400); }
      if (payload.website) return json({ ok: true }); // honeypot: silently drop bots
      const app = clean(payload.app || 'tolkprov', 40);
      if (!['tolkprov', 'tolk-ovning', 'svenska-ovning', 'sweden-tools', 'medborgarskapsprov', 'still-good'].includes(app)) {
        return json({ error: 'Invalid app' }, 400);
      }
      if (!Array.isArray(payload.reports) || payload.reports.length < 1 ||
          payload.reports.length > MAX_REPORTS) {
        return json({ error: 'Invalid reports array' }, 400);
      }
      if (!(await verifyTurnstile(clean(payload.turnstileToken, 2048), env))) {
        return json({ error: 'Turnstile verification failed' }, 403);
      }
      if (!(await rateLimit(request, env))) return json({ error: 'Rate limit exceeded' }, 429);

      const receivedAt = new Date().toISOString();
      const reports = payload.reports.map((r) => ({
        key: clean(r.key, 200),
        type: REPORT_TYPES.includes(clean(r.type, 80)) ? clean(r.type, 80) : 'other',
        itemId: clean(r.itemId, 200),
        title: clean(r.title || r.label, 500),
        label: clean(r.label || r.title, 500),
        language: clean(r.language || r.lang, 20),
        lang: clean(r.lang || r.language, 20),
        level: clean(r.level, 40),
        category: clean(r.category, 80),
        timepoint: clean(r.timepoint, 40),
        note: clean(r.note, 500),
        date: clean(r.date || r.timestamp, 40),
        timestamp: clean(r.timestamp || r.date, 40),
      })).filter((r) => (r.key || r.itemId) && (r.label || r.title));
      if (!reports.length) return json({ error: 'No valid reports' }, 400);
      const id = crypto.randomUUID();
      const withdrawToken = `${crypto.randomUUID()}.${crypto.randomUUID()}`;
      const record = {
        id, app, status: 'new', receivedAt, reports,
        note: clean(payload.note, 500),
        withdrawTokenHash: await sha256(withdrawToken),
      };
      await env.REPORTS.put(`report:${id}`, JSON.stringify(record));
      return json({ ok: true, id, withdrawToken, receivedAt }, 201);
    }

    if (request.method === 'GET' && url.pathname === '/reports') {
      if (!requireAdmin(request, env)) return json({ error: 'Unauthorized' }, 401);
      const listed = await env.REPORTS.list({ prefix: 'report:', limit: 1000 });
      const records = [];
      for (const key of listed.keys) {
        const value = await env.REPORTS.get(key.name, 'json');
        if (value) records.push(value);
      }
      const appFilter = clean(url.searchParams.get('app'), 40);
      const typeFilter = clean(url.searchParams.get('type'), 80);
      const statusFilter = clean(url.searchParams.get('status'), 20);
      const filtered = records.filter((record) =>
        (!appFilter || (record.app || 'tolkprov') === appFilter) &&
        (statusFilter
          ? (record.status || 'new') === statusFilter
          : (record.status || 'new') !== 'withdrawn') &&
        (!typeFilter || (record.reports || []).some((r) => r.type === typeFilter)))
        .map(({ withdrawTokenHash, ...record }) => record);
      filtered.sort((a, b) => String(b.receivedAt).localeCompare(String(a.receivedAt)));
      return json({ reports: filtered, listComplete: listed.list_complete });
    }

    if (request.method === 'POST' &&
        /^\/reports\/[^/]+\/withdraw$/.test(url.pathname)) {
      const id = decodeURIComponent(url.pathname.split('/')[2]);
      const payload = await request.json().catch(() => ({}));
      const token = clean(payload.withdrawToken, 200);
      if (!token) return json({ error: 'Missing withdrawToken' }, 400);
      const record = await env.REPORTS.get(`report:${id}`, 'json');
      if (!record) return json({ error: 'Not found' }, 404);
      if (!record.withdrawTokenHash ||
          !timingSafeEqual(record.withdrawTokenHash, await sha256(token))) {
        return json({ error: 'Invalid withdrawToken' }, 403);
      }
      if (record.status !== 'withdrawn') {
        record.status = 'withdrawn';
        record.withdrawnAt = new Date().toISOString();
        await env.REPORTS.put(`report:${id}`, JSON.stringify(record));
      }
      return json({ ok: true, id, status: 'withdrawn' });
    }

    if (request.method === 'PATCH' && url.pathname.startsWith('/reports/')) {
      if (!requireAdmin(request, env)) return json({ error: 'Unauthorized' }, 401);
      const id = decodeURIComponent(url.pathname.slice('/reports/'.length));
      const payload = await request.json().catch(() => ({}));
      const status = clean(payload.status, 20);
      if (!['new', 'read', 'done', 'ignored'].includes(status)) {
        return json({ error: 'Invalid status' }, 400);
      }
      const record = await env.REPORTS.get(`report:${id}`, 'json');
      if (!record) return json({ ok: true, updated: 0, status });
      record.status = status;
      record.statusUpdatedAt = new Date().toISOString();
      await env.REPORTS.put(`report:${id}`, JSON.stringify(record));
      return json({ ok: true, updated: 1, status });
    }

    if (request.method === 'DELETE' && url.pathname.startsWith('/reports/')) {
      if (!requireAdmin(request, env)) return json({ error: 'Unauthorized' }, 401);
      const id = decodeURIComponent(url.pathname.slice('/reports/'.length));
      const existed = await env.REPORTS.get(`report:${id}`);
      await env.REPORTS.delete(`report:${id}`);
      return json({ ok: true, deleted: existed ? 1 : 0 });
    }

    return json({ error: 'Not found' }, 404);
  },
};
