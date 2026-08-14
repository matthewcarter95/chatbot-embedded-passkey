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
 *   GET  /health
 */

'use strict';

const ALLOWED_ORIGIN = process.env.CORS_ORIGIN || 'https://talk.dvlysolutions.com';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization',
  'Access-Control-Max-Age': '86400'
};

// Route handlers — each module exports async (event) => { statusCode, body }
const routes = {
  'POST /api/passkey/signup-challenge': () => require('./api/passkey-signup-challenge'),
  'POST /api/passkey/signup':           () => require('./api/passkey-signup'),
  'POST /api/passkey/login-challenge':  () => require('./api/passkey-login-challenge'),
  'POST /api/passkey/login':            () => require('./api/passkey-login'),
  'POST /api/chat':                     () => require('./api/chat'),
};

function respond(statusCode, body, extraHeaders = {}) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', ...CORS_HEADERS, ...extraHeaders },
    body: typeof body === 'string' ? body : JSON.stringify(body)
  };
}

exports.handler = async (event) => {
  const method = (event.requestContext?.http?.method ?? event.httpMethod ?? 'GET').toUpperCase();
  const path   = event.requestContext?.http?.path   ?? event.path ?? '/';

  // Preflight
  if (method === 'OPTIONS') return respond(204, '');

  // Health check
  if (method === 'GET' && path === '/health') return respond(200, { ok: true });

  const routeKey = `${method} ${path}`;
  const handlerFactory = routes[routeKey];

  if (!handlerFactory) return respond(404, { error: 'Not found' });

  // Parse JSON body (Function URLs base64-encode binary bodies)
  let parsedBody = {};
  try {
    const raw = event.isBase64Encoded
      ? Buffer.from(event.body ?? '', 'base64').toString('utf8')
      : (event.body ?? '{}');
    parsedBody = JSON.parse(raw || '{}');
  } catch {
    return respond(400, { error: 'Invalid JSON body' });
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
    headers: Object.fromEntries(
      Object.entries(event.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])
    )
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
    if (!responseSent) return respond(204, '');
    return respond(statusCode, responseBody);
  } catch (err) {
    console.error('Unhandled error in route', routeKey, err);
    return respond(500, { error: 'Internal server error' });
  }
};
