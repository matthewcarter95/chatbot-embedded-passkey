'use strict';

/**
 * api/tenant-status.js
 *
 * Lightweight follow-up to /api/provision-tenant. Tenant creation returns
 * immediately, but configuration runs asynchronously and can take longer than
 * API Gateway's 30s integration timeout — so the frontend polls this route to
 * watch a tenant transition to "ready".
 *
 * Auth: the signed-in user's chat access token (aud AUTH0_AUDIENCE). The actual
 * status read is performed with an M2M token (aud api://metrics), same as
 * api/provision-tenant.js.
 */

const { jwtVerify, createRemoteJWKSet } = require('jose');

const AUTH0_DOMAIN      = process.env.AUTH0_DOMAIN;
const AUTH0_AUDIENCE    = process.env.AUTH0_AUDIENCE || 'api://kb/';
const M2M_CLIENT_ID     = process.env.AUTH0_M2M_CLIENT_ID;
const M2M_CLIENT_SECRET = process.env.AUTH0_M2M_CLIENT_SECRET;
const METRICS_AUDIENCE  = process.env.AUTH0_METRICS_AUDIENCE || 'api://metrics';
const REPORTS_API_URL   = (process.env.REPORTS_API_URL ||
  'https://vn82pol5a6.execute-api.us-east-1.amazonaws.com').replace(/\/$/, '');
// Canonical public MCP host (see provision-tenant.js). The endpoint reported to
// agents must use this host, which matches the per-tenant resource-server audience.
const MCP_BASE_URL      = (process.env.MCP_BASE_URL ||
  'https://ciam-mcp.dvlysolutions.com').replace(/\/$/, '');

let _jwks = null;
function getJwks() {
  if (!_jwks) _jwks = createRemoteJWKSet(new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`));
  return _jwks;
}

let _cachedToken = null;
async function getM2MToken() {
  const now = Date.now();
  if (_cachedToken && _cachedToken.expiresAt > now + 60_000) return _cachedToken.token;
  const res = await fetch(`https://${AUTH0_DOMAIN}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'client_credentials',
      client_id: M2M_CLIENT_ID,
      client_secret: M2M_CLIENT_SECRET,
      audience: METRICS_AUDIENCE,
    }),
  });
  if (!res.ok) throw new Error(`M2M token fetch failed (${res.status})`);
  const data = await res.json();
  _cachedToken = { token: data.access_token, expiresAt: now + (data.expires_in ?? 3600) * 1000 };
  return _cachedToken.token;
}

module.exports = async function tenantStatusHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: 'Sign in required' });

  try {
    await jwtVerify(token, getJwks(), {
      issuer: `https://${AUTH0_DOMAIN}/`,
      audience: AUTH0_AUDIENCE,
    });
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session — please sign in again' });
  }

  const tenantId = req.body?.tenant_id;
  if (!tenantId || typeof tenantId !== 'string') {
    return res.status(400).json({ error: 'tenant_id is required' });
  }

  try {
    const m2m = await getM2MToken();
    const r = await fetch(`${REPORTS_API_URL}/tenants/${encodeURIComponent(tenantId)}/status`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${m2m}`, Accept: 'application/json' },
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) {
      return res.status(r.status).json({ error: body.error || `HTTP ${r.status}` });
    }
    return res.json({
      ok: true,
      ...body,
      ready: body.status === 'ready',
      mcp_endpoint: `${MCP_BASE_URL}/mcp/${tenantId}`,
    });
  } catch (err) {
    console.error('[tenant-status] error:', err.message);
    return res.status(502).json({ error: err.message });
  }
};
