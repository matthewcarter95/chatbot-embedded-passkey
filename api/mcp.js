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
 *  - The MCP server authorises per-tenant ownership on the caller's Auth0 `sub`.
 *    Our M2M `sub` is a configured trusted proxy, so we pass the real end-user's
 *    identity via X-Auth0-Sub / X-Auth0-Email and the server attributes the call
 *    to them (see mcp-tenant/index.ts).
 */

const MCP_PROTOCOL_VERSION = '2025-06-18';

const AUTH0_DOMAIN      = process.env.AUTH0_DOMAIN;
const M2M_CLIENT_ID     = process.env.AUTH0_M2M_CLIENT_ID;
const M2M_CLIENT_SECRET = process.env.AUTH0_M2M_CLIENT_SECRET;
const METRICS_AUDIENCE  = process.env.AUTH0_METRICS_AUDIENCE || 'api://metrics';
const REPORTS_API_URL   = (process.env.REPORTS_API_URL ||
  'https://vn82pol5a6.execute-api.us-east-1.amazonaws.com').replace(/\/$/, '');

let _cachedToken = null;
async function getM2MToken() {
  const now = Date.now();
  if (_cachedToken && _cachedToken.expiresAt > now + 60_000) return _cachedToken.token;
  const res = await fetch(`https://${AUTH0_DOMAIN}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type:    'client_credentials',
      client_id:     M2M_CLIENT_ID,
      client_secret: M2M_CLIENT_SECRET,
      audience:      METRICS_AUDIENCE,
    }),
  });
  if (!res.ok) throw new Error(`M2M token fetch failed (${res.status})`);
  const data = await res.json();
  _cachedToken = { token: data.access_token, expiresAt: now + (data.expires_in ?? 3600) * 1000 };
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
