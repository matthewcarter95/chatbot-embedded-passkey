'use strict';

/**
 * api/usage.js
 *
 * Fetches usage data from the DVLY Reports Lambda on behalf of an authenticated
 * user. The Lambda's custom authorizer requires:
 *   - aud:   api://metrics
 *   - scope: view:usage
 *
 * Strategy: pick the single most relevant report based on the user's message
 * rather than firing all four in parallel. This keeps cold Athena start time
 * to one query (~3-5s warm, ~8-12s cold) instead of four.
 *
 * Report endpoints (all GET, require ?tenant=):
 *   /reports/registrations  – daily signup counts (last N days)
 *   /reports/logins         – daily success/failure counts
 *   /reports/event-types    – top event types by volume
 *   /reports/active-users   – distinct active users over 7d and 30d windows
 */

const AUTH0_DOMAIN      = process.env.AUTH0_DOMAIN;
const M2M_CLIENT_ID     = process.env.AUTH0_M2M_CLIENT_ID;
const M2M_CLIENT_SECRET = process.env.AUTH0_M2M_CLIENT_SECRET;
const METRICS_AUDIENCE  = process.env.AUTH0_METRICS_AUDIENCE || 'api://metrics';
const REPORTS_API_URL   = (process.env.REPORTS_API_URL ||
  'https://vn82pol5a6.execute-api.us-east-1.amazonaws.com').replace(/\/$/, '');

// In-process token cache
let _cachedToken = null;

async function getM2MToken() {
  const now = Date.now();
  if (_cachedToken && _cachedToken.expiresAt > now + 60_000) {
    return _cachedToken.token;
  }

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

  if (!res.ok) {
    const text = await res.text();
    throw new Error(`M2M token fetch failed (${res.status}): ${text}`);
  }

  const data = await res.json();
  _cachedToken = {
    token:     data.access_token,
    expiresAt: now + (data.expires_in ?? 3600) * 1000,
  };
  return _cachedToken.token;
}

async function fetchReport(token, reportPath, tenantId, days = 30, user = null) {
  const url = new URL(`${REPORTS_API_URL}/reports/${reportPath}`);
  url.searchParams.set('tenant', tenantId);
  url.searchParams.set('days', String(days));

  const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
  // The reports API authenticates with our M2M (trusted-proxy) client, but
  // authorizes against the END user's tenants. Forward the end-user identity so
  // the authorizer can resolve the correct tenant set (mirrors api/mcp.js).
  if (user?.sub) {
    headers['X-Auth0-Sub'] = user.sub;
    headers['X-Auth0-Email'] = user.email || '';
  }

  const res = await fetch(url.toString(), {
    method: 'GET',
    headers,
  });

  if (!res.ok) {
    const text = await res.text();
    throw new Error(`/reports/${reportPath} error (${res.status}): ${text}`);
  }

  return res.json();
}

/**
 * Pick the most relevant report type(s) based on keywords in the user message.
 * Returns an array of report names to fetch (usually just one).
 */
function selectReports(message) {
  const m = (message || '').toLowerCase();

  // Registration / signup signals
  if (/\b(sign.?up|registr|new user|enroll|onboard)\b/.test(m)) {
    return ['registrations'];
  }
  // Active user signals
  if (/\b(active user|dau|mau|unique user|distinct user)\b/.test(m)) {
    return ['active-users'];
  }
  // Login / authentication signals
  if (/\b(login|log.?in|sign.?in|auth|authenticat|success|fail|error|attempt)\b/.test(m)) {
    return ['logins'];
  }
  // Generic "everything" / overview signals
  if (/\b(overview|summary|all|everything|dashboard|breakdown|event)\b/.test(m)) {
    return ['event-types', 'logins'];
  }

  // Default: logins — success/failure counts, most directly useful
  return ['logins'];
}

/**
 * High-level helper: fetch the most relevant report(s) for the user's message.
 * A hard 25s timeout guards against cold Athena starts.
 *
 * @param {string[]} allowedTenants
 * @param {string|null} preferredTenant
 * @param {string} [userMessage='']  - Used to pick the most relevant report
 * @param {number} [days=30]
 * @returns {Promise<{ tenantId: string, data: object } | null>}
 */
async function getUsageData(allowedTenants, preferredTenant = null, userMessage = '', days = 30, user = null) {
  if (!allowedTenants || allowedTenants.length === 0) return null;

  const tenantId = (preferredTenant && allowedTenants.includes(preferredTenant))
    ? preferredTenant
    : allowedTenants[0];

  const TIMEOUT_MS = 25_000;
  const timeout = new Promise((_, reject) =>
    setTimeout(() => reject(new Error(`Usage fetch timed out after ${TIMEOUT_MS}ms`)), TIMEOUT_MS)
  );

  try {
    const result = await Promise.race([_fetchSelectedReports(tenantId, userMessage, days, user), timeout]);
    return result;
  } catch (err) {
    console.warn(`[usage] getUsageData(${tenantId}) failed:`, err.message);
    return null;
  }
}

async function _fetchSelectedReports(tenantId, userMessage, days, user = null) {
  const token = await getM2MToken();
  const reports = selectReports(userMessage);

  console.log(`[usage] fetching reports [${reports.join(', ')}] for tenant ${tenantId}`);

  const settled = await Promise.allSettled(
    reports.map(r => fetchReport(token, r, tenantId, days, user).then(d => ({ report: r, result: d })))
  );

  const data = {};
  let anySucceeded = false;

  for (const outcome of settled) {
    if (outcome.status === 'fulfilled') {
      const { report, result } = outcome.value;
      data[report] = result?.data ?? result;
      anySucceeded = true;
    } else {
      console.warn(`[usage] report failed:`, outcome.reason?.message);
    }
  }

  if (!anySucceeded) {
    throw new Error('All selected report endpoints failed');
  }

  console.log(`[usage] result for ${tenantId}:`, JSON.stringify(data).slice(0, 300));
  return { tenantId, data };
}

const BAR_PALETTE = ['#0b5394', '#6aa84f', '#e69138', '#cc0000', '#674ea7', '#45818e', '#a64d79', '#bf9000'];

/**
 * Build a Chart.js-friendly chart spec from fetched report data.
 * Deterministic server-side construction — the LLM never has to emit chart JSON.
 *
 * Report shapes:
 *   logins       [{ date, success, failed }]            -> grouped bars (success/failed)
 *   registrations[{ date, count }]                      -> single-series bar
 *   event-types  [{ event_type, count }]                -> single-series bar
 *   active-users [{ active_7d, active_30d }]            -> single-series bar (2 buckets)
 *
 * @param {object} data  - shape: { <reportName>: array }
 * @returns {object|null} Chart spec or null if no plottable data.
 */
function buildChartSpec(data) {
  if (!data || typeof data !== 'object') return null;

  const sortedByDate = rows =>
    (Array.isArray(rows) ? rows : [])
      .slice()
      .sort((a, b) => String(a.date).localeCompare(String(b.date)));

  if (Array.isArray(data.logins) && data.logins.length > 0) {
    const rows = sortedByDate(data.logins);
    return {
      type: 'bar',
      title: `Daily logins — last ${rows.length} days`,
      labels: rows.map(r => r.date),
      datasets: [
        { label: 'Successful', data: rows.map(r => Number(r.success) || 0), color: '#24a148' },
        { label: 'Failed',     data: rows.map(r => Number(r.failed) || 0),  color: '#da1e28' },
      ],
    };
  }

  if (Array.isArray(data.registrations) && data.registrations.length > 0) {
    const rows = sortedByDate(data.registrations);
    return {
      type: 'bar',
      title: `Daily registrations — last ${rows.length} days`,
      labels: rows.map(r => r.date),
      datasets: [{ label: 'Registrations', data: rows.map(r => Number(r.count) || 0), color: BAR_PALETTE[0] }],
    };
  }

  if (Array.isArray(data['event-types']) && data['event-types'].length > 0) {
    const rows = data['event-types'].slice(0, 20); // cap to keep readable
    return {
      type: 'bar',
      title: 'Top event types by volume',
      labels: rows.map(r => r.event_type),
      datasets: [{
        label: 'Events',
        data: rows.map(r => Number(r.count) || 0),
        color: BAR_PALETTE.slice(0, rows.length),
      }],
    };
  }

  if (Array.isArray(data['active-users']) && data['active-users'].length > 0) {
    const row = data['active-users'][0];
    return {
      type: 'bar',
      title: 'Active users',
      labels: ['Last 7 days', 'Last 30 days'],
      datasets: [{
        label: 'Active users',
        data: [Number(row.active_7d) || 0, Number(row.active_30d) || 0],
        color: BAR_PALETTE[0],
      }],
    };
  }

  return null;
}

module.exports = { getUsageData, fetchReport, getM2MToken, buildChartSpec };
