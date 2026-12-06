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
const { getM2MToken, REPORTS_API_URL: MCP_REPORTS_API_URL } = require('./mcp');

const AUTH0_DOMAIN      = process.env.AUTH0_DOMAIN;
const AUTH0_AUDIENCE    = process.env.AUTH0_AUDIENCE || 'api://kb/';
const REPORTS_API_URL   = MCP_REPORTS_API_URL;
// Canonical public MCP host (see provision-tenant.js). The endpoint reported to
// agents must use this host, which matches the per-tenant resource-server audience.
const MCP_BASE_URL      = (process.env.MCP_BASE_URL ||
  'https://ciam-mcp.dvlysolutions.com').replace(/\/$/, '');

let _jwks = null;
function getJwks() {
  if (!_jwks) _jwks = createRemoteJWKSet(new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`));
  return _jwks;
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
