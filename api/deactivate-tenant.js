'use strict';

const { jwtVerify, createRemoteJWKSet } = require('jose');
const { getM2MToken, REPORTS_API_URL: MCP_REPORTS_API_URL } = require('./mcp');

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const AUTH0_AUDIENCE = process.env.AUTH0_AUDIENCE || 'api://kb/';
const REPORTS_API_URL = MCP_REPORTS_API_URL;

let _jwks = null;
function getJwks() {
  if (!_jwks) _jwks = createRemoteJWKSet(new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`));
  return _jwks;
}

module.exports = async function deactivateTenantHandler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: 'Sign in required' });

  let payload = null;
  try {
    ({ payload } = await jwtVerify(token, getJwks(), {
      issuer: `https://${AUTH0_DOMAIN}/`,
      audience: AUTH0_AUDIENCE,
    }));
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session — please sign in again' });
  }
  const sub = payload?.sub;
  if (!sub) return res.status(401).json({ error: 'Invalid session' });

  const tenantId = req.body?.tenant_id;
  const confirm = req.body?.confirm;
  const tenantName = req.body?.tenant_name;
  if (!tenantId || typeof tenantId !== 'string') return res.status(400).json({ error: 'tenant_id is required' });
  if (confirm !== true) return res.status(400).json({ error: 'Confirmation required' });

  try {
    const m2m = await getM2MToken();
    const r = await fetch(`${REPORTS_API_URL}/tenants/${encodeURIComponent(tenantId)}/deactivate`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${m2m}`,
        'Content-Type': 'application/json',
        'X-Auth0-Sub': sub,
        'X-Auth0-Email': payload.email || req.body?.email || '',
      },
      body: JSON.stringify({ confirm: true, tenant_name: tenantName || null }),
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) return res.status(r.status).json({ error: body.error || body.message || `HTTP ${r.status}` });
    return res.json({ ok: true, ...body });
  } catch (err) {
    console.error('[deactivate-tenant] error:', err.message);
    return res.status(502).json({ error: err.message });
  }
};
