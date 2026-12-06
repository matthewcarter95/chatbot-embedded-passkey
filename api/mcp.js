'use strict';

/**
 * api/mcp.js
 *
 * Thin JSON-RPC client for the per-tenant hosted MCP server exposed by the
 * streaming-reporting service at `{REPORTS_API_URL}/mcp/{tenantId}`.
 *
 * Auth flow (mirrors api/provision-tenant.js):
 *  - The route is protected by the shared Auth0 Lambda authorizer, which needs a
 *    token with aud `api://metrics` + scope `view:usage`. The chat user's own
 *    token is aud `api://kb/`, so we mint an M2M token here instead.
 *  - Authentication uses private_key_jwt (RS256). The private key PEM is stored
 *    in AWS SSM Parameter Store (SecureString) and fetched once at cold start.
 *    No client secret is used or stored in the Lambda environment.
 *  - The MCP server authorises per-tenant ownership on the caller's Auth0 `sub`.
 *    Our M2M `sub` is a configured trusted proxy, so we pass the real end-user's
 *    identity via X-Auth0-Sub / X-Auth0-Email and the server attributes the call
 *    to them (see mcp-tenant/index.ts).
 */

const { SSMClient, GetParameterCommand } = require('@aws-sdk/client-ssm');
const { SignJWT, importPKCS8 } = require('jose');

const MCP_PROTOCOL_VERSION = '2025-06-18';

const AUTH0_DOMAIN     = process.env.AUTH0_DOMAIN;
const M2M_CLIENT_ID    = process.env.AUTH0_M2M_CLIENT_ID;
const METRICS_AUDIENCE = process.env.AUTH0_METRICS_AUDIENCE || 'api://metrics';
const REPORTS_API_URL  = (process.env.REPORTS_API_URL ||
  'https://vn82pol5a6.execute-api.us-east-1.amazonaws.com').replace(/\/$/, '');
const SSM_KEY_NAME     = process.env.M2M_PRIVATE_KEY_SSM_NAME || '/dvly/chatbot/m2m-private-key';

// Private key is loaded once per Lambda container and held in memory.
let _privateKey = null;
async function getPrivateKey() {
  if (_privateKey) return _privateKey;
  const ssm = new SSMClient({ region: process.env.AWS_REGION || 'us-east-1' });
  const { Parameter } = await ssm.send(new GetParameterCommand({
    Name: SSM_KEY_NAME,
    WithDecryption: true,
  }));
  _privateKey = await importPKCS8(Parameter.Value, 'RS256');
  return _privateKey;
}

let _cachedToken = null;
async function getM2MToken() {
  if (_cachedToken && _cachedToken.expiresAt > Date.now() + 60_000) return _cachedToken.token;

  const privateKey = await getPrivateKey();
  const now = Math.floor(Date.now() / 1000);

  // Build a short-lived client_assertion JWT (RFC 7523 / private_key_jwt)
  const clientAssertion = await new SignJWT({})
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer(M2M_CLIENT_ID)
    .setSubject(M2M_CLIENT_ID)
    .setAudience(`https://${AUTH0_DOMAIN}/`)
    .setIssuedAt(now)
    .setExpirationTime('2m')
    .setJti(crypto.randomUUID())
    .sign(privateKey);

  const res = await fetch(`https://${AUTH0_DOMAIN}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type:            'client_credentials',
      client_id:             M2M_CLIENT_ID,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion:      clientAssertion,
      audience:              METRICS_AUDIENCE,
    }),
  });
  if (!res.ok) throw new Error(`M2M token fetch failed (${res.status}): ${await res.text()}`);
  const data = await res.json();
  _cachedToken = {
    token:     data.access_token,
    expiresAt: Date.now() + (data.expires_in ?? 3600) * 1000,
  };
  return _cachedToken.token;
}

/**
 * Parse an MCP HTTP response, which may be either application/json or an SSE
 * stream (text/event-stream) whose final `data:` line carries the JSON-RPC reply.
 */
async function parseMcpResponse(res) {
  const contentType = res.headers.get('content-type') || '';
  const text = await res.text();
  if (contentType.includes('text/event-stream')) {
    const lines = text.split('\n').filter((l) => l.startsWith('data:'));
    for (let i = lines.length - 1; i >= 0; i--) {
      try { return JSON.parse(lines[i].replace(/^data:\s?/, '')); } catch { /* try earlier line */ }
    }
    throw new Error('No JSON payload in SSE response');
  }
  return JSON.parse(text);
}

/**
 * Perform a single JSON-RPC call against a tenant's MCP server and return the
 * `result` field, throwing on transport, auth, or JSON-RPC errors.
 */
async function mcpRequest(tenantId, ctx, method, params) {
  const token = await getM2MToken();
  const res = await fetch(`${REPORTS_API_URL}/mcp/${encodeURIComponent(tenantId)}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json, text/event-stream',
      'Authorization': `Bearer ${token}`,
      'MCP-Protocol-Version': MCP_PROTOCOL_VERSION,
      'X-Auth0-Sub': ctx.sub,
      'X-Auth0-Email': ctx.email || '',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: params ?? {} }),
  });

  const body = await parseMcpResponse(res).catch(() => ({}));
  if (!res.ok) {
    const detail = body?.error || body?.message || `HTTP ${res.status}`;
    throw new Error(`MCP request failed: ${detail}`);
  }
  if (body?.error) {
    const e = body.error;
    throw new Error(typeof e === 'string' ? e : (e.message || JSON.stringify(e)));
  }
  return body.result;
}

/**
 * List the tools exposed by a tenant's MCP server.
 * @returns {Promise<Array<{name:string,description?:string,inputSchema?:object}>>}
 */
async function listTools(tenantId, ctx) {
  const result = await mcpRequest(tenantId, ctx, 'tools/list', {});
  return Array.isArray(result?.tools) ? result.tools : [];
}

/**
 * Invoke a tool on a tenant's MCP server.
 * @returns {Promise<object>} the raw CallToolResult ({content, isError})
 */
async function callTool(tenantId, ctx, name, args) {
  return mcpRequest(tenantId, ctx, 'tools/call', { name, arguments: args ?? {} });
}

/**
 * Flatten a CallToolResult's content blocks into plain text for the model.
 */
function toolResultToText(result) {
  const blocks = Array.isArray(result?.content) ? result.content : [];
  const parts = blocks.map((b) => {
    if (typeof b === 'string') return b;
    if (b?.type === 'text' && typeof b.text === 'string') return b.text;
    if (b?.type === 'resource' && b.resource?.text) return b.resource.text;
    try { return JSON.stringify(b); } catch { return ''; }
  }).filter(Boolean);
  const text = parts.join('\n').trim() || '(no output)';
  return result?.isError ? `ERROR: ${text}` : text;
}

module.exports = { listTools, callTool, toolResultToText, getM2MToken, REPORTS_API_URL, MCP_PROTOCOL_VERSION };
