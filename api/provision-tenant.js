'use strict';

/**
 * api/provision-tenant.js
 *
 * Creates + configures a managed Auth0 tenant for the signed-in chat user by
 * proxying to the streaming-reporting API:
 *   POST  {REPORTS_API_URL}/tenants
 *   GET   {REPORTS_API_URL}/tenants/{tenantId}/status   (poll while configuring)
 *
 * Auth flow:
 *  - The user's chat access token (aud AUTH0_AUDIENCE) is verified here to get
 *    their Auth0 `sub`. Their identity is passed to the provisioning API via
 *    X-Auth0-Sub / X-Auth0-Email headers.
 *  - The provisioning API requires a token with aud api://metrics + view:usage,
 *    so we mint an M2M token (same pattern as api/usage.js) and call it with
 *    that. The streaming-reporting provisioner only honours the identity headers
 *    when the *verified* caller is a configured trusted proxy (this M2M client),
 *    so the created tenant is owned by the chat user, not the M2M client.
 *
 * Returns once provisioning is done (ready) or the poll budget expires, so the
 * chat can report a live status instead of a bare 202.
 */

const { jwtVerify, createRemoteJWKSet } = require('jose');
const { getM2MToken, REPORTS_API_URL: MCP_REPORTS_API_URL } = require('./mcp');

const AUTH0_DOMAIN        = process.env.AUTH0_DOMAIN;
const AUTH0_CLIENT_ID     = process.env.AUTH0_CLIENT_ID;
const AUTH0_AUDIENCE      = process.env.AUTH0_AUDIENCE || 'api://kb/';
const REPORTS_API_URL     = MCP_REPORTS_API_URL;
// Canonical public MCP host. The per-tenant resource-server identifier (and the
// audience clients must request) is baked in as `${MCP_BASE_URL}/mcp/${tenantId}`,
// so the endpoint we hand to agents must use this host — not the raw execute-api URL.
const MCP_BASE_URL        = (process.env.MCP_BASE_URL ||
  'https://ciam-mcp.dvlysolutions.com').replace(/\/$/, '');

// API Gateway HTTP APIs cap the integration timeout at 30s, so the whole
// handler must return comfortably under that even though tenant configuration
// runs asynchronously. Keep the poll budget well under 30s and, if the tenant
// is still configuring, return its details with status "provisioning" — the
// frontend reports that instead of hanging (which would trigger a CORS-less 504).
const POLL_TIMEOUT_MS     = 18_000;
const POLL_INTERVAL_MS    = 2_500;

let _jwks = null;
function getJwks() {
  if (!_jwks) _jwks = createRemoteJWKSet(new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`));
  return _jwks;
}

function sanitizeTenantName(input) {
  // Auth0 tenant_name constraints: max 63 chars, must match
  // ^[a-z0-9][-a-z0-9]{1,62}[a-z0-9]$ (no leading/trailing dash).
  const slug = String(input || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+/, '')
    .slice(0, 63)
    .replace(/-+$/, '');
  return slug;
}

function defaultTenantName(userEmail) {
  const base = sanitizeTenantName((userEmail || 'user').split('@')[0]) || 'user';
  const suffix = `${Date.now().toString(36).slice(-4)}${Math.random().toString(36).slice(2, 5)}`;
  const trimmedBase = base.slice(0, 63 - suffix.length - 1).replace(/-+$/, '') || 'user';
  return `${trimmedBase}-${suffix}`;
}

function normalizeCustomDomainHostname(input) {
  const host = String(input || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/[/?#].*$/, '')
    .replace(/\.$/, '');
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(host) ? host : null;
}

async function requestProvision(token, tenantName, sub, email, agent, enableIdv, region, type, customDomainHostname) {
  const res = await fetch(`${REPORTS_API_URL}/tenants`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${token}`,
      'X-Auth0-Sub': sub,
      'X-Auth0-Email': email || '',
    },
    body: JSON.stringify({
      tenant_name: tenantName,
      region:      region || 'us',
      type:        type || 'dev',
      custom_domain_hostname: customDomainHostname || undefined,
      agent:       agent || 'unknown',
      enable_idv:  !!enableIdv,
    }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = body.detail || body.error || `HTTP ${res.status}`;
    throw new Error(`Tenant creation failed: ${detail}`);
  }
  return body;
}

async function requestStatus(token, tenantId) {
  const res = await fetch(`${REPORTS_API_URL}/tenants/${tenantId}/status`, {
    method: 'GET',
    headers: { 'Authorization': `Bearer ${token}`, 'Accept': 'application/json' },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`Status check failed: ${body.error || `HTTP ${res.status}`}`);
  }
  return body;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

module.exports = async function provisionTenantHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (!token) {
    return res.status(401).json({ error: 'Sign in required to create a tenant' });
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
  const sub = payload.sub;

  // Derive email from the verified id_token when present, then token claims, then body.
  let email = null;
  const idToken = req.body?.idToken;
  if (idToken && typeof idToken === 'string') {
    try {
      const { payload: idPayload } = await jwtVerify(idToken, getJwks(), {
        issuer: `https://${AUTH0_DOMAIN}/`,
        audience: AUTH0_CLIENT_ID || '',
      });
      email = idPayload.email || email;
    } catch {
      email = null;
    }
  }
  email = email || payload.email || req.body?.email || null;

  const requestedName = sanitizeTenantName(req.body?.tenant_name);
  const tenantName = requestedName || defaultTenantName(email);
  const allowedRegions = new Set(['us', 'eu', 'au', 'jp', 'ca', 'uk']);
  const requestedRegion = String(req.body?.region || '').toLowerCase();
  const region = allowedRegions.has(requestedRegion) ? requestedRegion : 'us';
  const typeMap = { dev: 'dev', development: 'dev', test: 'test', testing: 'test', staging: 'test', qa: 'test', prod: 'prod', production: 'prod' };
  const type = typeMap[String(req.body?.type || '').toLowerCase()] || 'dev';
  const customDomainHostname = normalizeCustomDomainHostname(req.body?.custom_domain_hostname);

  try {
    const m2m = await getM2MToken();
    const created = await requestProvision(m2m, tenantName, sub, email, req.body?.agent, req.body?.enable_idv, region, type, customDomainHostname);

    // Poll until configured (ready/failed) or the budget expires.
    const tenantId = created.tenant_id;
    let statusInfo = {
      tenant_id: tenantId,
      tenant_name: created.tenant_name ?? tenantName,
      domain: created.domain,
      status: created.status ?? 'provisioning',
    };

    const deadline = Date.now() + POLL_TIMEOUT_MS;
    while (Date.now() < deadline) {
      await sleep(POLL_INTERVAL_MS);
      try {
        statusInfo = { ...statusInfo, ...(await requestStatus(m2m, tenantId)) };
        if (statusInfo.status !== 'provisioning') break;
      } catch (err) {
        console.warn('[provision-tenant] status poll:', err.message);
        // Transient — keep polling until the deadline
      }
    }

    const ready = statusInfo.status === 'ready';
    return res.json({
      ok: true,
      tenant_id: tenantId,
      tenant_name: statusInfo.tenant_name,
      domain: statusInfo.domain,
      status: statusInfo.status,
      ready,
      configured_at: statusInfo.configured_at ?? null,
      error: statusInfo.error ?? null,
      warning: statusInfo.warning ?? null,
      custom_domain: statusInfo.custom_domain ?? null,
      custom_domain_app_url: statusInfo.custom_domain_app_url ?? (statusInfo.custom_domain ? `https://${statusInfo.custom_domain}` : null),
      custom_domain_apex: statusInfo.custom_domain_apex ?? null,
      custom_domain_rp_id: statusInfo.custom_domain_rp_id ?? null,
      custom_domain_status: statusInfo.custom_domain_status ?? null,
      custom_domain_verification_status: statusInfo.custom_domain_verification_status ?? null,
      custom_domain_cname_name: statusInfo.custom_domain_cname_name ?? null,
      custom_domain_cname_value: statusInfo.custom_domain_cname_value ?? null,
      custom_domain_error: statusInfo.custom_domain_error ?? null,
      mcp_endpoint: `${MCP_BASE_URL}/mcp/${tenantId}`,
    });
  } catch (err) {
    console.error('[provision-tenant] error:', err.message);
    return res.status(502).json({ error: err.message });
  }
};