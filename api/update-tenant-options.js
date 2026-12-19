'use strict';

const { jwtVerify, createRemoteJWKSet } = require('jose');
const { getM2MToken, REPORTS_API_URL } = require('./mcp');

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const AUTH0_CLIENT_ID = process.env.AUTH0_CLIENT_ID;
const AUTH0_AUDIENCE = process.env.AUTH0_AUDIENCE || 'api://kb/';

let _jwks = null;
function getJwks() {
  if (!_jwks) _jwks = createRemoteJWKSet(new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`));
  return _jwks;
}

function normalizeHostname(input) {
  const host = String(input || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/[/?#].*$/, '')
    .replace(/\.$/, '');
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(host) ? host : null;
}

module.exports = async function updateTenantOptionsHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (!token) {
    return res.status(401).json({ error: 'Sign in required' });
  }

  let payload = null;
  try {
    ({ payload } = await jwtVerify(token, getJwks(), {
      issuer: `https://${AUTH0_DOMAIN}/`,
      audience: AUTH0_AUDIENCE,
    }));
  } catch {
    payload = null;
  }
  if (!payload?.sub) {
    return res.status(401).json({ error: 'Invalid or expired session — please sign in again' });
  }

  const tenantId = String(req.body?.tenant_id || '').trim();
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(tenantId)) {
    return res.status(400).json({ error: 'Invalid tenant_id' });
  }

  if (typeof req.body?.enable_idv !== 'boolean') {
    return res.status(400).json({ error: 'enable_idv must be a boolean' });
  }

  const rawHostname = req.body?.custom_domain_hostname;
  const hostname = normalizeHostname(rawHostname);
  if (rawHostname && !hostname) {
    return res.status(400).json({ error: 'Invalid custom domain hostname' });
  }

  let email = payload.email || req.body?.email || null;
  const idToken = req.body?.idToken;
  if (idToken && typeof idToken === 'string') {
    try {
      const { payload: idPayload } = await jwtVerify(idToken, getJwks(), {
        issuer: `https://${AUTH0_DOMAIN}/`,
        audience: AUTH0_CLIENT_ID || '',
      });
      email = idPayload.email || email;
    } catch {
      email = email || null;
    }
  }

  try {
    const m2m = await getM2MToken();
    const upstream = await fetch(`${REPORTS_API_URL}/tenants/${encodeURIComponent(tenantId)}/options`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${m2m}`,
        'X-Auth0-Sub': payload.sub,
        'X-Auth0-Email': email || '',
      },
      body: JSON.stringify({
        enable_idv: req.body.enable_idv,
        custom_domain_hostname: hostname || null,
      }),
    });
    const data = await upstream.json().catch(() => ({}));
    if (!upstream.ok) {
      const detail = data.detail || data.error || `HTTP ${upstream.status}`;
      return res.status(upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502)
        .json({ error: `Tenant update failed: ${detail}` });
    }
    return res.json({ ok: true, ...data });
  } catch (err) {
    console.error('[update-tenant-options] error:', err.message);
    return res.status(502).json({ error: err.message });
  }
};
