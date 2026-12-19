/**
 * DVLY Solutions Chatbot — Lambda handler
 *
 * Invoked via Lambda Function URL (no API Gateway).
 * CloudFront sits in front at talk-api.dvlysolutions.com.
 *
 * Routes (all POST unless noted):
 *   POST /api/passkey/signup-challenge
 *   POST /api/passkey/signup
 *   POST /api/passkey/login-challenge
 *   POST /api/passkey/login
 *   POST /api/chat
 *   POST /api/meeting-summary
 *   GET  /health
 */

'use strict';

const ALLOWED_ORIGINS = (process.env.CORS_ORIGIN || 'https://talk.dvlysolutions.com,https://dvlysolutions.com,https://www.dvlysolutions.com,http://localhost:3000,http://localhost:5173,http://localhost:8080')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

function getCorsHeaders(requestOrigin) {
  const isAllowed = requestOrigin && (ALLOWED_ORIGINS.includes(requestOrigin) || ALLOWED_ORIGINS.includes('*'));
  const origin = isAllowed ? requestOrigin : ALLOWED_ORIGINS[0];
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization,X-Auth-Token',
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin'
  };
}

// Route handlers — each module exports async (event) => { statusCode, body }
const routes = {
  'POST /api/passkey/signup-challenge': () => require('./api/passkey-signup-challenge'),
  'POST /api/passkey/signup':           () => require('./api/passkey-signup'),
  'POST /api/passkey/login-challenge':  () => require('./api/passkey-login-challenge'),
  'POST /api/passkey/login':            () => require('./api/passkey-login'),
  'POST /api/chat':                     () => require('./api/chat'),
  'GET /api/hubspot/install':           () => require('./api/hubspot-install'),
  'GET /api/hubspot/callback':          () => require('./api/hubspot-callback'),
  'POST /api/lead':                     () => require('./api/lead'),
  'POST /api/meeting-summary':          () => require('./api/meeting-summary'),
  'POST /api/mnda':                     () => require('./api/docuseal'),
  'POST /api/managed-msa/init':         () => require('./api/managed-msa'),
  'POST /api/provision-tenant':         () => require('./api/provision-tenant'),
  'POST /api/tenant-status':            () => require('./api/tenant-status'),
  'POST /api/update-tenant-options':    () => require('./api/update-tenant-options'),
  'POST /api/deactivate-tenant':        () => require('./api/deactivate-tenant'),
};

function respond(statusCode, body, extraHeaders = {}, requestOrigin = '') {
  const isHtml = typeof body === 'string' && body.trim().startsWith('<');
  const contentType = isHtml ? 'text/html; charset=utf-8' : 'application/json';
  return {
    statusCode,
    headers: { 'Content-Type': contentType, ...getCorsHeaders(requestOrigin), ...extraHeaders },
    body: typeof body === 'string' ? body : JSON.stringify(body)
  };
}

exports.handler = async (event) => {
  const method = (event.requestContext?.http?.method ?? event.httpMethod ?? 'GET').toUpperCase();
  const path   = event.requestContext?.http?.path   ?? event.path ?? '/';
  const headers = Object.fromEntries(
    Object.entries(event.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])
  );
  const requestOrigin = headers['origin'] || '';

  // Preflight
  if (method === 'OPTIONS') return respond(204, '', { 'Cache-Control': 'no-store' }, requestOrigin);

  // Health check
  if (method === 'GET' && path === '/health') return respond(200, { ok: true }, {}, requestOrigin);

  const routeKey = `${method} ${path}`;
  const handlerFactory = routes[routeKey];

  if (!handlerFactory) return respond(404, { error: 'Not found' }, {}, requestOrigin);

  // Parse JSON body (Function URLs base64-encode binary bodies)
  let parsedBody = {};
  try {
    const raw = event.isBase64Encoded
      ? Buffer.from(event.body ?? '', 'base64').toString('utf8')
      : (event.body ?? '{}');
    parsedBody = JSON.parse(raw || '{}');
  } catch {
    return respond(400, { error: 'Invalid JSON body' }, {}, requestOrigin);
  }

  // Build a minimal req/res shim so handlers stay compatible with express-style signatures
  // while still being callable from this native Lambda context.
  let statusCode = 200;
  let responseBody = {};
  let responseSent = false;

  const req = {
    method,
    path,
    body: parsedBody,
    query: event.queryStringParameters || {},
    headers
  };

  const res = {
    status(code) { statusCode = code; return res; },
    json(data) {
      responseBody = data;
      responseSent = true;
      return res;
    },
    send(data) {
      responseBody = data;
      responseSent = true;
      return res;
    }
  };

  try {
    const handler = handlerFactory();
    await handler(req, res);
    if (!responseSent) return respond(204, '', {}, requestOrigin);
    return respond(statusCode, responseBody, {}, requestOrigin);
  } catch (err) {
    console.error('Unhandled error in route', routeKey, err);
    return respond(500, { error: 'Internal server error' }, {}, requestOrigin);
  }
};
