'use strict';

const API_BASE = 'https://talk-api.dvlysolutions.com';
const ASSESSMENT_API_BASE = 'https://sdfkj9nd4e.execute-api.us-east-1.amazonaws.com/prod';
const AUTH0_DOMAIN = window.AUTH0_CONFIG?.domain;
const CLIENT_ID = window.AUTH0_CONFIG?.clientId;

let currentUser = null;         // { email, sub, accessToken }
let conversationHistory = [];   // [{ role, content }]
let postProvisionState = null;

// Assessment state
let assessmentState = {
  active: false,
  assessmentId: null,
  status: null,          // 'scoping' | 'active' | 'complete'
  domainScores: {},
};

// ---------------------------------------------------------------------------
// Passkey signup
// ---------------------------------------------------------------------------
window.signup = async function signup() {
  clearError();
  const emailInput = document.getElementById('signupEmail');
  const email = emailInput ? emailInput.value.trim() : null;
  if (!email || !email.includes('@')) {
    showError('Please enter a valid email address.');
    return;
  }

  try {
    // 1. Get registration challenge from Auth0
    const challengeRes = await fetch(`${API_BASE}/api/passkey/signup-challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: CLIENT_ID,
        realm: 'passkey',
        user_profile: { email, name: email.split('@')[0] }
      })
    });
    const challengeData = await challengeRes.json();
    if (!challengeRes.ok) throw new Error(challengeData.error_description || challengeData.message || challengeData.error || 'Challenge failed');

    // 2. Create WebAuthn credential
    const opts = challengeData.authn_params_public_key;
    opts.challenge = base64UrlToBuffer(opts.challenge);
    opts.user.id   = base64UrlToBuffer(opts.user.id);

    const credential = await navigator.credentials.create({ publicKey: opts });

    // 3. Complete signup → get tokens
    const tokenRes = await fetch(`${API_BASE}/api/passkey/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: CLIENT_ID,
        auth_session: challengeData.auth_session,
        credential: {
          id: credential.id,
          rawId: bufferToBase64Url(credential.rawId),
          type: credential.type,
          response: {
            clientDataJSON:    bufferToBase64Url(credential.response.clientDataJSON),
            attestationObject: bufferToBase64Url(credential.response.attestationObject)
          }
        }
      })
    });
    const tokenData = await tokenRes.json();
    if (!tokenRes.ok) throw new Error(tokenData.error_description || tokenData.message || tokenData.error || 'Signup failed');

    setUser(email, tokenData);
  } catch (err) {
    showError('Sign up failed: ' + err.message);
  }
};

// ---------------------------------------------------------------------------
// Passkey login
// ---------------------------------------------------------------------------
window.login = async function login() {
  clearError();

  try {
    // 1. Get authentication challenge
    const challengeRes = await fetch(`${API_BASE}/api/passkey/login-challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: CLIENT_ID, realm: 'passkey' })
    });
    const challengeData = await challengeRes.json();
    if (!challengeRes.ok) throw new Error(challengeData.error_description || challengeData.message || challengeData.error || 'Challenge failed');

    // 2. Get WebAuthn assertion from authenticator
    const opts = challengeData.authn_params_public_key ?? challengeData.publicKey;
    if (opts?.challenge) opts.challenge = base64UrlToBuffer(opts.challenge);
    if (opts?.allowCredentials) {
      opts.allowCredentials = opts.allowCredentials.map(c => ({
        ...c, id: base64UrlToBuffer(c.id)
      }));
    }

    const assertion = await navigator.credentials.get({ publicKey: opts });

    // 3. Complete login → get tokens
    const tokenRes = await fetch(`${API_BASE}/api/passkey/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: CLIENT_ID,
        auth_session: challengeData.auth_session,
        credential: {
          id: assertion.id,
          rawId: bufferToBase64Url(assertion.rawId),
          type: assertion.type,
          response: {
            clientDataJSON:    bufferToBase64Url(assertion.response.clientDataJSON),
            authenticatorData: bufferToBase64Url(assertion.response.authenticatorData),
            signature:         bufferToBase64Url(assertion.response.signature),
            userHandle: assertion.response.userHandle
              ? bufferToBase64Url(assertion.response.userHandle)
              : null
          }
        }
      })
    });
    const tokenData = await tokenRes.json();
    if (!tokenRes.ok) throw new Error(tokenData.error_description || tokenData.message || tokenData.error || 'Login failed');

    // Extract email from id_token (verified by Auth0, not user-provided)
    let email = null;
    if (tokenData.id_token) {
      try {
        const payload = JSON.parse(atob(tokenData.id_token.split('.')[1]));
        email = payload.email || null;
      } catch { /* id_token parse failed */ }
    }
    if (!email) throw new Error('Could not determine identity from passkey. Please sign up instead.');

    setUser(email, tokenData);
  } catch (err) {
    showError('Log in failed: ' + err.message);
  }
};

// ---------------------------------------------------------------------------
// Logout
// ---------------------------------------------------------------------------
window.logout = function logout() {
  currentUser = null;
  conversationHistory = [];
  localStorage.removeItem('dvly_access_token');
  localStorage.removeItem('dvly_user');
  showLoginView();
};

// ---------------------------------------------------------------------------
// Chat
// ---------------------------------------------------------------------------
window.sendMessage = async function sendMessage() {
  const input = document.getElementById('messageInput');
  const message = input.value.trim();
  if (!message) return;

  if (postProvisionState) {
    appendMessage(message, 'user');
    input.value = '';
    conversationHistory.push({ role: 'user', content: message });
    const answer = await handlePostProvisionAnswer(message);
    conversationHistory.push({ role: 'assistant', content: answer });
    appendMessage(answer, 'assistant');
    return;
  }

  appendMessage(message, 'user');
  input.value = '';

  // Add to history immediately so it's included in the request
  conversationHistory.push({ role: 'user', content: message });

  try {
    const headers = { 'Content-Type': 'application/json' };
    if (currentUser?.accessToken) {
      headers['Authorization'] = `Bearer ${currentUser.accessToken}`;
    }

    const res = await fetch(`${API_BASE}/api/chat`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        message,
        email: currentUser?.email ?? null,
        idToken: currentUser?.idToken ?? null,
        history: conversationHistory.slice(0, -1), // prior turns only
        assessmentActive: assessmentState.active,  // guard: prevent double-trigger
      })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Chat error');

    let reply = data.response;

    // Check for usage chart token [[CHART:{...}]] and extract it for rendering
    const chartMatch = reply.match(/\[\[CHART:(\{.*?\})\]\](?:\s*$|\s*\n)/s) || reply.match(/\[\[CHART:(\{.*?\})\]\]/s);
    let chartSpec = null;
    if (chartMatch) {
      try { chartSpec = JSON.parse(chartMatch[1]); }
      catch (e) { console.warn('Bad CHART token', e); }
      reply = reply.replace(/\[\[CHART:\{.*?\}\]\]/gs, '').trim();
    }

    const tenantsMatch = reply.match(/\[\[TENANTS:(\[.*?\])\]\]/s);
    let tenantsList = null;
    if (tenantsMatch) {
      try { tenantsList = JSON.parse(tenantsMatch[1]); }
      catch (e) { console.warn('Bad TENANTS token', e); }
      reply = reply.replace(/\[\[TENANTS:\[.*?\]\]\]/gs, '').trim();
    }
    if (!tenantsList && Array.isArray(data.tenants)) tenantsList = data.tenants;

    // Check for meeting scheduling trigger
    const hasMeetingTrigger = reply.includes('[SCHEDULE_MEETING]');
    reply = reply.replace(/\[SCHEDULE_MEETING\]/g, '').trim();

    // Check for Managed MSA / contract signing trigger
    const hasMsaTrigger = reply.includes('[START_MSA]') || reply.includes('[START_CONTRACT]');
    reply = reply.replace(/\[START_MSA\]/g, '').replace(/\[START_CONTRACT\]/g, '').trim();

    // Check for MNDA / DocuSeal signing trigger
    const hasSigningTrigger = reply.includes('[START_SIGNING]');
    reply = reply.replace(/\[START_SIGNING\]/g, '').trim();

    // Check for CMM assessment trigger (either via marker in reply or explicit flag from API)
    const hasAssessmentMarker = reply.includes('[START_ASSESSMENT]');
    reply = reply.replace(/\[START_ASSESSMENT\]/g, '').trim();
    const hasAssessmentTrigger = hasAssessmentMarker || data.hasAssessmentTrigger;

    // Check for managed-tenant provisioning trigger
    const hasProvisionIntent = reply.includes('[PROVISION_TENANT]');
    reply = reply.replace(/\[PROVISION_TENANT\]/g, '').trim();
    const provisionOptions = data.provisionOptions || null;

    const displayReply = reply.replace(/\[\[PROVISION_STATE:[^\]]*\]\]/g, '').trim();
    conversationHistory.push({ role: 'assistant', content: reply });
    appendMessage(displayReply, 'assistant');
    if (chartSpec) renderChart(chartSpec);
    if (tenantsList) renderTenantTable(tenantsList);

    // Auto-open inline meeting scheduler when AI detects scheduling intent
    if (hasMeetingTrigger) {
      setTimeout(() => showInlineScheduler(), 500);
    }

    // Start Managed MSA e-sign process when the AI offers one
    if (hasMsaTrigger) {
      setTimeout(() => startManagedMsaSigning(), 500);
    }

    // Start MNDA e-sign process when the AI offers one
    if (hasSigningTrigger) {
      setTimeout(() => startMndaSigning(), 500);
    }

    // Open CMM assessment panel when AI detects assessment intent
    if (hasAssessmentTrigger && !assessmentState.active) {
      setTimeout(() => startAssessment(), 500);
    }

    // Provision a managed Auth0 tenant for the signed-in user
    if (hasProvisionIntent) {
      setTimeout(() => provisionTenant(message, provisionOptions), 300);
    }
  } catch (err) {
    appendMessage('Sorry, something went wrong. Please try again.', 'assistant error');
    // Remove the failed user message from history to avoid a broken turn
    conversationHistory.pop();
  }
};

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------
function setUser(email, tokenData) {
  const accessToken = tokenData.access_token;
  const idToken = tokenData.id_token ?? null;
  currentUser = { email, sub: tokenData.user_id ?? tokenData.sub, accessToken, idToken };
  localStorage.setItem('dvly_access_token', accessToken);
  localStorage.setItem('dvly_user', JSON.stringify({ email, sub: currentUser.sub, idToken }));
  showChatView();
}

function showChatView() {
  document.getElementById('loginView').classList.add('hidden');
  document.getElementById('chatView').classList.remove('hidden');
  document.getElementById('userInfo').textContent = currentUser?.email ?? '';
  const schedBtn = document.getElementById('scheduleBtn');
  if (schedBtn) schedBtn.disabled = false;
}

function showLoginView() {
  document.getElementById('chatView').classList.add('hidden');
  document.getElementById('loginView').classList.remove('hidden');
  document.getElementById('chatBox').innerHTML = '';
  const schedBtn = document.getElementById('scheduleBtn');
  if (schedBtn) schedBtn.disabled = true;
}

function appendMessage(text, role) {
  const box = document.getElementById('chatBox');
  const div = document.createElement('div');
  div.className = `message ${role}`;
  const parts = String(text || '').split(/(https?:\/\/[^\s)]+)/g);
  parts.forEach((part, i) => {
    if (i % 2 === 1) {
      const a = document.createElement('a');
      a.href = part; a.textContent = part; a.target = '_blank'; a.rel = 'noopener noreferrer';
      a.style.textDecoration = 'underline';
      div.appendChild(a);
    } else if (part) {
      div.appendChild(document.createTextNode(part));
    }
  });
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

// Render a Chart.js chart from a [[CHART:{...}]] spec into the chat feed.
// Spec: { type: 'bar'|'line', title, labels: [...], datasets: [{label, data, color}] }
function renderChart(spec) {
  if (!window.Chart || !spec || !Array.isArray(spec.labels) || !Array.isArray(spec.datasets)) {
    return;
  }
  const box = document.getElementById('chatBox');
  const wrap = document.createElement('div');
  wrap.className = 'message assistant chart-message';

  if (spec.title) {
    const title = document.createElement('div');
    title.className = 'chart-title';
    title.textContent = spec.title;
    wrap.appendChild(title);
  }

  const canvas = document.createElement('canvas');
  canvas.style.maxHeight = '260px';
  canvas.style.height = '220px';
  canvas.style.width = '100%';
  wrap.appendChild(canvas);
  box.appendChild(wrap);

  try {
    // Per-dataset color: string for 1 dataset, array for multi-color series (event-types)
    const datasets = spec.datasets.map((ds, i) => {
      const color = Array.isArray(ds.color) ? ds.color[i] : ds.color;
      const bg = color || 'rgba(11, 83, 148, 0.55)';
      const border = color || 'rgba(11, 83, 148, 1)';
      if (spec.type === 'line' || ds.filled === false || Array.isArray(ds.color)) {
        return {
          label: ds.label,
          data: ds.data,
          backgroundColor: Array.isArray(ds.color) ? ds.color.map(c => c + 'CC') : bg,
          borderColor: Array.isArray(ds.color) ? ds.color : border,
          borderWidth: 1,
        };
      }
      return { label: ds.label, data: ds.data, backgroundColor: bg, borderColor: border, borderWidth: 1 };
    });

    new window.Chart(canvas.getContext('2d'), {
      type: spec.type === 'line' ? 'line' : 'bar',
      data: { labels: spec.labels, datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: 'bottom' } },
        scales: {
          y: { beginAtZero: true },
          x: { ticks: { maxRotation: 45, autoSkip: true, maxTicksLimit: 15 } },
        },
      },
    });
  } catch (err) {
    console.warn('Chart render failed', err);
    wrap.remove();
  }
  box.scrollTop = box.scrollHeight;
}

// ---------------------------------------------------------------------------
// Managed tenant provisioning
// ---------------------------------------------------------------------------
// Handles the [PROVISION_TENANT] marker: calls /api/provision-tenant with the
// signed-in user's session, then surfaces the resulting tenant card.
window.provisionTenant = async function provisionTenant(requestedText, provisionOptions) {
  if (!currentUser?.accessToken) {
    appendMessage('Please sign in first to create a tenant.', 'assistant error');
    return;
  }
  const opts = provisionOptions || {};
  const requestedName = opts.tenant_name || extractTenantName(requestedText) || extractTenantNameFromHistory();
  appendMessage(
    requestedName
      ? `Creating "${requestedName}" (us/dev). This usually takes about a minute...`
      : 'Creating your tenant (us/dev). This usually takes about a minute...',
    'assistant'
  );

  try {
    const res = await fetch(`${API_BASE}/api/provision-tenant`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${currentUser.accessToken}`,
      },
      body: JSON.stringify({
        idToken: currentUser.idToken ?? null,
        email: currentUser.email ?? null,
        tenant_name: requestedName || null,
        region: opts.region || 'us',
        type: opts.type || 'dev',
        agent: opts.agent || null,
        enable_idv: !!opts.enable_idv,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Tenant provisioning failed');

    renderTenantCard(data);
    if (data.ready) {
      appendMessage(`Your tenant ${data.domain} is live and fully configured.`, 'assistant');
      promptForTenantExtras(data, opts);
    } else {
      const detail = data.error ? ` (${data.error})` : '';
      appendMessage(
        `Your tenant ${data.domain || data.tenant_name} is created and finishing configuration (${data.status})${detail}. ` +
        `I'll let you know as soon as it's ready.`,
        'assistant'
      );
      const final = await pollTenantUntilReady(data.tenant_id, currentUser.accessToken);
      if (final && final.status === 'ready') {
        appendMessage(`Your tenant ${final.domain || data.domain} is now fully configured and ready to use.`, 'assistant');
        promptForTenantExtras(final, opts);
      } else if (final && final.status === 'failed') {
        appendMessage(`Configuration of your tenant ran into a problem${final.error ? `: ${final.error}` : ''}.`, 'assistant error');
      }
    }
  } catch (err) {
    appendMessage(`Couldn't create your tenant: ${err.message}`, 'assistant error');
  }
};

// Polls /api/tenant-status until the tenant is ready/failed or the budget runs out.
async function pollTenantUntilReady(tenantId, token, attempts = 60, intervalMs = 3000) {
  for (let i = 0; i < attempts; i++) {
    await new Promise((r) => setTimeout(r, intervalMs));
    try {
      const res = await fetch(`${API_BASE}/api/tenant-status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
        body: JSON.stringify({ tenant_id: tenantId }),
      });
      const s = await res.json();
      if (res.ok && (s.status === 'ready' || s.status === 'failed')) return s;
    } catch { /* transient — keep polling */ }
  }
  return null;
}

function normalizeHostnameInput(input) {
  const host = String(input || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/[/?#].*$/, '')
    .replace(/\.$/, '');
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(host) ? host : null;
}

function promptForTenantExtras(info, opts) {
  if (!info?.tenant_id || postProvisionState) return;
  const options = opts || {};
  const state = {
    tenantId: info.tenant_id,
    tenantName: info.tenant_name || null,
    enableIdv: !!options.enable_idv,
    customDomainHostname: normalizeHostnameInput(options.custom_domain_hostname),
    step: null,
  };
  if (!state.enableIdv) {
    state.step = 'idv';
    postProvisionState = state;
    appendMessage('Optional add-on: do you want to enable identity verification (IDV) on this tenant? Persona charges per verification. Reply yes or no.', 'assistant');
    return;
  }
  if (!state.customDomainHostname && !info.custom_domain) {
    state.step = 'domain';
    postProvisionState = state;
    appendMessage("Optional: do you want a custom Auth0 login domain? Reply with a hostname like auth.example.com, or 'skip'.", 'assistant');
  }
}

async function handlePostProvisionAnswer(message) {
  const state = postProvisionState;
  if (!state) return '';
  const answer = message.trim().toLowerCase();

  if (state.step === 'idv') {
    if (/^(yes|y|enable|enabled|on|add|add it|please|ok|okay)$/.test(answer)) state.enableIdv = true;
    else if (/^(no|n|skip|none|off|dont|don't)$/.test(answer)) state.enableIdv = false;
    else return 'Please reply yes or no for IDV.';
    state.step = 'domain';
    return "Optional: do you want a custom Auth0 login domain? Reply with a hostname like auth.example.com, or 'skip'.";
  }

  if (state.step === 'domain') {
    let hostname = null;
    if (!/^(no|n|skip|none)$/.test(answer)) {
      hostname = normalizeHostnameInput(message);
      if (!hostname) return "Please reply with a valid hostname like auth.example.com, or 'skip'.";
    }
    state.step = 'applying';
    try {
      const res = await fetch(`${API_BASE}/api/update-tenant-options`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${currentUser.accessToken}`,
        },
        body: JSON.stringify({
          idToken: currentUser.idToken ?? null,
          email: currentUser.email ?? null,
          tenant_id: state.tenantId,
          enable_idv: state.enableIdv,
          custom_domain_hostname: hostname,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || 'Tenant update failed');
      postProvisionState = null;
      const idvText = state.enableIdv ? 'IDV will be enabled' : 'IDV will stay off';
      const domainText = hostname ? `custom domain ${hostname} will be configured` : 'custom domain was skipped';
      return `${idvText}; ${domainText}. The tenant will be ready again shortly.`;
    } catch (err) {
      state.step = 'domain';
      return `Couldn't apply those options: ${err.message}. Reply with a hostname or 'skip' to try again.`;
    }
  }

  return '';
}

// Extracts a requested tenant name from the user's message, if any.
// Handles quoted names ("strategic-011"), "called/named X", and slug-like tokens.
function extractTenantName(text) {
  if (!text) return null;
  const quoted = text.match(/['"]([a-z0-9][a-z0-9 _-]{1,61})['"]/i);
  if (quoted) return quoted[1].trim();
  const named = text.match(/\b(?:called|named|name it|name is|tenant name is|tenant name)\s+([a-z0-9][a-z0-9_-]{1,61})/i);
  if (named) return named[1].trim();
  const slug = text.match(/\b([a-z][a-z0-9]+(?:-[a-z0-9]+){1,})\b/i);
  if (slug && slug[1].length >= 4) return slug[1].trim();
  return null;
}

function extractTenantNameFromHistory() {
  const msgs = (conversationHistory || []).filter(m => m.role === 'user').map(m => m.content);
  for (let i = msgs.length - 1; i >= 0; i--) {
    const n = extractTenantName(msgs[i]);
    if (n) return n;
  }
  return null;
}

function copyTextWithFeedback(btn, text, original) {
  if (!text) return;
  try {
    navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    btn.textContent = 'Copied';
  }
  setTimeout(() => { btn.textContent = original; }, 1500);
}

function customDomainSummary(t) {
  const lines = [];
  if (t.custom_domain) lines.push(`Auth domain: ${t.custom_domain}`);
  if (t.custom_domain_app_url) lines.push(`Use in apps: ${t.custom_domain_app_url}`);
  if (t.custom_domain_rp_id) lines.push(`RP ID: ${t.custom_domain_rp_id}`);
  if (t.custom_domain_cname_name && t.custom_domain_cname_value) {
    lines.push(`CNAME: ${t.custom_domain_cname_name} -> ${t.custom_domain_cname_value}`);
  } else if (t.custom_domain_status) {
    lines.push(`Status: ${t.custom_domain_status}`);
  }
  if (t.custom_domain_error) lines.push(`Setup issue: ${t.custom_domain_error}`);
  return lines;
}

function formatCustomDomainInstructions(info) {
  if (!info) return '';
  const name = info.tenant_name || info.tenant_id || 'tenant';
  if (info.custom_domain_error) {
    return `Custom-domain setup for ${name} is pending: ${info.custom_domain_error}`;
  }
  if (!info.custom_domain) return '';
  const lines = [
    `Custom domain for ${name}: ${info.custom_domain}`,
    `Use ${info.custom_domain_app_url || `https://${info.custom_domain}`} as the Auth0 domain in your apps.`,
    `Passkey RP ID: ${info.custom_domain_rp_id || info.custom_domain_apex || info.custom_domain}.`,
  ];
  if (info.custom_domain_cname_name && info.custom_domain_cname_value) {
    const apex = info.custom_domain_apex || info.custom_domain_cname_name.split('.').slice(-2).join('.');
    lines.push(
      `DNS: at the provider for ${apex}, create CNAME ${info.custom_domain_cname_name} -> ${info.custom_domain_cname_value}.`,
      'Keep any proxy/CDN setting off for this record, wait for propagation, then verify the domain in Auth0.',
      'Keep this CNAME in place permanently so Auth0 can renew the certificate.'
    );
  } else {
    lines.push('Auth0 is still preparing the DNS verification record; ask me again shortly for the CNAME.');
  }
  return lines.join('\n');
}

function renderTenantTable(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return;
  const box = document.getElementById('chatBox');
  const wrap = document.createElement('div');
  wrap.className = 'message assistant';
  wrap.style.maxWidth = '100%';
  wrap.style.width = '100%';
  const card = document.createElement('div');
  card.style.cssText = 'border:1px solid #cbd5e1;border-radius:10px;padding:10px 12px;background:#f8fafc;overflow-x:auto;max-width:100%;';
  const table = document.createElement('table');
  table.style.cssText = 'width:100%;border-collapse:collapse;font-size:12px;line-height:1.4;color:#334155;';
  const thead = document.createElement('thead');
  const hr = document.createElement('tr');
  ['Tenant','Status','MCP URL',''].forEach(h => {
    const th = document.createElement('th');
    th.textContent = h;
    th.style.cssText = 'text-align:left;padding:6px 8px;border-bottom:1px solid #cbd5e1;color:#0b5394;font-weight:600;white-space:nowrap;';
    hr.appendChild(th);
  });
  thead.appendChild(hr); table.appendChild(thead);
  const tbody = document.createElement('tbody');
  rows.forEach(t => {
    const tr = document.createElement('tr');
    const tdName = document.createElement('td');
    tdName.style.cssText = 'padding:8px;vertical-align:top;border-bottom:1px solid #e2e8f0;';
    const name = document.createElement('div'); name.style.fontWeight='600'; name.textContent = t.tenant_name || t.tenant_id || '(unnamed)';
    tdName.appendChild(name);
    const tdStatus = document.createElement('td');
    tdStatus.style.cssText = 'padding:8px;vertical-align:top;border-bottom:1px solid #e2e8f0;white-space:nowrap;';
    tdStatus.textContent = t.status || '';
    const tdUrl = document.createElement('td');
    tdUrl.style.cssText = 'padding:8px;vertical-align:top;border-bottom:1px solid #e2e8f0;word-break:break-all;';
    const code = document.createElement('code'); code.style.cssText='font-size:11px;'; code.textContent=t.mcp_endpoint||''; tdUrl.appendChild(code);
    const tdBtn = document.createElement('td');
    tdBtn.style.cssText = 'padding:8px;vertical-align:top;border-bottom:1px solid #e2e8f0;';
    const btn = document.createElement('button'); btn.textContent='Copy URL'; btn.className='btn-sm';
    btn.style.cssText='white-space:nowrap;padding:4px 10px;font-size:11px;margin-right:6px;';
    btn.onclick = async () => {
      const url = t.mcp_endpoint || '';
      try { await navigator.clipboard.writeText(url); btn.textContent='Copied'; }
      catch { const ta=document.createElement('textarea'); ta.value=url; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); btn.textContent='Copied'; }
      setTimeout(()=>{btn.textContent='Copy URL';},1500);
    };
    const deact = document.createElement('button'); deact.textContent='Deactivate'; deact.className='btn-sm';
    deact.style.cssText='white-space:nowrap;padding:4px 10px;font-size:11px;border-color:#fca5a5;color:#b91c1c;background:#fff;';
    deact.onclick = async () => {
      const name = t.tenant_name || t.tenant_id;
      const ok = confirm(`Are you sure you want to deactivate "${name}"?\n\nThe friendly name cannot be reused. The tenant will be removed from your list and Auth0 tenant deletion will be queued.`);
      if (!ok) return;
      deact.disabled = true; deact.textContent='...';
      try {
        const res = await fetch(`${API_BASE}/api/deactivate-tenant`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...(currentUser?.accessToken ? { 'Authorization': `Bearer ${currentUser.accessToken}` } : {}) },
          body: JSON.stringify({ tenant_id: t.tenant_id, tenant_name: t.tenant_name || null, confirm: true, email: currentUser?.email || null })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Deactivation failed');
        tr.style.opacity='0.45'; deact.textContent='Deactivated'; tdStatus.textContent=data.status || 'delete_requested';
        appendMessage(data.message || `Deactivation requested for "${name}".`, 'assistant');
      } catch (err) {
        deact.disabled=false; deact.textContent='Deactivate';
        appendMessage(`Couldn't deactivate tenant: ${err.message}`, 'assistant error');
      }
    };
    tdBtn.appendChild(btn);

    tdBtn.appendChild(deact);
    tr.appendChild(tdName); tr.appendChild(tdStatus); tr.appendChild(tdUrl); tr.appendChild(tdBtn);
    tbody.appendChild(tr);
  });
  table.appendChild(tbody); card.appendChild(table); wrap.appendChild(card); box.appendChild(wrap); box.scrollTop = box.scrollHeight;
}

// Renders a tenant summary card (MCP endpoint + status) into the chat feed.
function renderTenantCard(info) {
  const box = document.getElementById('chatBox');
  const wrap = document.createElement('div');
  wrap.className = 'message assistant';
  const card = document.createElement('div');
  card.style.cssText = 'border:1px solid #cbd5e1;border-radius:10px;padding:12px 14px;background:#f8fafc;max-width:560px;';
  const title = document.createElement('div');
  title.style.cssText = 'font-weight:600;margin-bottom:8px;';
  title.textContent = `${info.tenant_name || 'Tenant'} — ${info.status || (info.ready ? 'ready' : 'provisioning')}`;
  const row = document.createElement('div');
  row.style.cssText = 'display:flex;gap:8px;align-items:flex-start;flex-wrap:wrap;font-size:12px;color:#475569;';
  const code = document.createElement('code');
  code.textContent = info.mcp_endpoint || '';
  code.style.cssText = 'word-break:break-all;flex:1;min-width:180px;';
  const btn = document.createElement('button');
  btn.textContent = 'Copy MCP URL';
  btn.className = 'btn-sm';
  btn.style.cssText = 'white-space:nowrap;padding:4px 10px;font-size:11px;';
  btn.onclick = () => copyTextWithFeedback(btn, info.mcp_endpoint || '', 'Copy MCP URL');
  row.appendChild(code);
  row.appendChild(btn);
  card.appendChild(title);
  card.appendChild(row);
  wrap.appendChild(card);
  box.appendChild(wrap);
  box.scrollTop = box.scrollHeight;
}

function showError(msg) {
  document.getElementById('authError').textContent = msg;
}

function clearError() {
  document.getElementById('authError').textContent = '';
}

// ---------------------------------------------------------------------------
// Meeting Scheduler (HubSpot)
// ---------------------------------------------------------------------------
window.openMeetingModal = function openMeetingModal() {
  if (!currentUser?.email) return;

  const modal = document.getElementById('meetingModal');
  const embed = document.getElementById('meetingSchedulerEmbed');

  const emailParam = encodeURIComponent(currentUser.email);
  embed.innerHTML = `<iframe src="https://meetings-na2.hubspot.com/matthew-keith-carter?email=${emailParam}" width="100%" height="500" frameborder="0" style="border:none;border-radius:8px;" title="Schedule a meeting"></iframe>`;

  modal.classList.remove('hidden');

  if (conversationHistory.length > 0) {
    const headers = { 'Content-Type': 'application/json' };
    if (currentUser.accessToken) headers['Authorization'] = `Bearer ${currentUser.accessToken}`;
    fetch(`${API_BASE}/api/meeting-summary`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ email: currentUser.email, conversationHistory })
    }).catch(() => {});
  }
};

window.closeMeetingModal = function closeMeetingModal() {
  document.getElementById('meetingModal').classList.add('hidden');
  document.getElementById('meetingSchedulerEmbed').innerHTML = '';
};

// ---------------------------------------------------------------------------
// Inline Meeting Scheduler (appears in chat area)
// ---------------------------------------------------------------------------
window.showInlineScheduler = async function showInlineScheduler() {
  if (!currentUser?.email) return;

  const scheduler = document.getElementById('inlineScheduler');
  const embed = document.getElementById('inlineSchedulerEmbed');
  const inputBar = document.getElementById('chatInputBar');

  scheduler.classList.add('active');
  inputBar.classList.add('scheduler-active');
  const emailParam = encodeURIComponent(currentUser.email);
  embed.innerHTML = `<iframe src="https://meetings-na2.hubspot.com/matthew-keith-carter?email=${emailParam}" width="100%" height="500" frameborder="0" style="border:none;border-radius:8px;" title="Schedule a meeting"></iframe>`;

  if (conversationHistory.length > 0) {
    const headers = { 'Content-Type': 'application/json' };
    if (currentUser.accessToken) headers['Authorization'] = `Bearer ${currentUser.accessToken}`;
    fetch(`${API_BASE}/api/meeting-summary`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ email: currentUser.email, conversationHistory })
    }).catch(() => {});
  }

  scheduler.scrollIntoView({ behavior: 'smooth', block: 'end' });
};

window.closeInlineScheduler = function closeInlineScheduler() {
  const scheduler = document.getElementById('inlineScheduler');
  const embed = document.getElementById('inlineSchedulerEmbed');
  const inputBar = document.getElementById('chatInputBar');

  scheduler.classList.remove('active');
  inputBar.classList.remove('scheduler-active');
  embed.innerHTML = '';
};

// ---------------------------------------------------------------------------
// Managed CIAM MSA / DocuSeal signing
// ---------------------------------------------------------------------------
async function startManagedMsaSigning() {
  if (!currentUser?.email) return;
  const headers = { 'Content-Type': 'application/json' };
  if (currentUser.accessToken) headers['Authorization'] = `Bearer ${currentUser.accessToken}`;

  try {
    const res = await fetch(`${API_BASE}/api/managed-msa/init`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ email: currentUser.email, name: currentUser.name || currentUser.email.split('@')[0] })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Could not start the signing process');

    const signingUrl = data.signing_url || data.url || data.submission_url;
    const box = document.getElementById('chatBox');
    const div = document.createElement('div');
    div.className = 'message assistant signing';
    if (signingUrl) {
      div.innerHTML = `<div style="margin-bottom:8px;"><strong>Managed CIAM MSA ready to sign</strong><br><span style="font-size:13px;color:var(--muted);">A Managed CIAM Service Agreement has been created for you. Open the document below to review and sign.</span></div><a class="btn-sign" href="${signingUrl}" target="_blank" rel="noopener">✍️ Review &amp; sign the MSA</a>`;
    } else {
      div.innerHTML = `<div><strong>MSA created.</strong><br><span style="font-size:13px;color:var(--muted);">Your signing document was created successfully. We&rsquo;ve emailed you to complete it.</span></div>`;
    }
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
  } catch (err) {
    appendMessage("I couldn't start the MSA signing process just yet — I'll note it for after our meeting.", 'assistant error');
    console.warn('Managed MSA start failed:', err.message);
  }
}

// MNDA / DocuSeal signing
// ---------------------------------------------------------------------------
async function startMndaSigning() {
  if (!currentUser?.email) return;
  const headers = { 'Content-Type': 'application/json' };
  if (currentUser.accessToken) headers['Authorization'] = `Bearer ${currentUser.accessToken}`;

  try {
    const res = await fetch(`${API_BASE}/api/mnda`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ email: currentUser.email, name: currentUser.email.split('@')[0] })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Could not start the signing process');

    // data contains e.g. { id, url } for the submission
        const signingUrl = data.signing_url || data.url || data.submission_url;
    const box = document.getElementById('chatBox');
    const div = document.createElement('div');
    div.className = 'message assistant signing';
    if (signingUrl) {
      div.innerHTML = `<div style="margin-bottom:8px;"><strong>MNDA ready to sign</strong><br><span style="font-size:13px;color:var(--muted);">A mutual NDA has been created for you and DVLY. Open the document below to review and sign.</span></div><a class="btn-sign" href="${signingUrl}" target="_blank" rel="noopener">✍️ Review &amp; sign the MNDA</a>`;
    } else {
      div.innerHTML = `<div><strong>MNDA created.</strong><br><span style="font-size:13px;color:var(--muted);">Your signing document was created successfully. We&rsquo;ve emailed you to complete it.</span></div>`;
    }
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
  } catch (err) {
    appendMessage('I couldn\'t start the signing process just yet — I\'ll note it for after our meeting.', 'assistant error');
    console.warn('MNDA start failed:', err.message);
  }
}

// ---------------------------------------------------------------------------
// CMM Assessment Panel
// ---------------------------------------------------------------------------

/**
 * Initialise a new assessment session with the CMM API and open the panel.
 */
window.startAssessment = async function startAssessment() {
  if (assessmentState.active) return; // already running

  const panel = document.getElementById('assessmentPanel');
  const inputBar = document.getElementById('chatInputBar');
  if (!panel) return;

  // Show loading state
  panel.classList.add('active');
  if (inputBar) inputBar.classList.add('assessment-active');
  setAssessmentPanelState('loading');

  try {
    const headers = { 'Content-Type': 'application/json' };
    if (currentUser?.accessToken) headers['Authorization'] = `Bearer ${currentUser.accessToken}`;

    const res = await fetch(`${ASSESSMENT_API_BASE}/api/assessment`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        action: 'init',
        email: currentUser?.email ?? null,
        subscriptions: currentUser?.subscriptions ?? [], // placeholder — not yet populated
      })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to start assessment');

    assessmentState = {
      active: true,
      assessmentId: data.assessmentId,
      status: data.status,
      domainScores: data.domainScores || {},
    };

    setAssessmentPanelState('active');
    appendAssessmentMessage(data.reply, 'bot');
    panel.scrollIntoView({ behavior: 'smooth', block: 'start' });

  } catch (err) {
    setAssessmentPanelState('error');
    console.warn('Assessment init failed:', err.message);
    appendAssessmentMessage(
      'I wasn\'t able to start the assessment right now — please try again in a moment.',
      'bot error'
    );
  }
};

/**
 * Send a user message in the assessment flow.
 */
window.sendAssessmentMessage = async function sendAssessmentMessage() {
  if (!assessmentState.active || !assessmentState.assessmentId) return;

  const input = document.getElementById('assessmentInput');
  const message = (input?.value || '').trim();
  if (!message) return;

  input.value = '';
  appendAssessmentMessage(message, 'user');
  setAssessmentTypingIndicator(true);

  try {
    const headers = { 'Content-Type': 'application/json' };
    if (currentUser?.accessToken) headers['Authorization'] = `Bearer ${currentUser.accessToken}`;

    const res = await fetch(`${ASSESSMENT_API_BASE}/api/assessment`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        action: 'turn',
        assessmentId: assessmentState.assessmentId,
        message,
        email: currentUser?.email ?? null,
      })
    });

    const data = await res.json();
    setAssessmentTypingIndicator(false);
    if (!res.ok) throw new Error(data.error || 'Assessment turn failed');

    assessmentState.status = data.status;
    assessmentState.domainScores = data.domainScores || assessmentState.domainScores;

    appendAssessmentMessage(data.reply, 'bot');

    if (data.status === 'complete') {
      setAssessmentPanelState('complete');
    }

    // Update domain score sidebar if any scores came back
    if (Object.keys(assessmentState.domainScores).length) {
      renderDomainScores(assessmentState.domainScores);
    }

  } catch (err) {
    setAssessmentTypingIndicator(false);
    appendAssessmentMessage('Something went wrong — please try again.', 'bot error');
    console.warn('Assessment turn failed:', err.message);
  }
};

/**
 * Close the assessment panel (does NOT cancel the session — it can be resumed).
 */
window.closeAssessmentPanel = function closeAssessmentPanel() {
  const panel = document.getElementById('assessmentPanel');
  const inputBar = document.getElementById('chatInputBar');
  if (panel) panel.classList.remove('active');
  if (inputBar) inputBar.classList.remove('assessment-active');
  // Keep assessmentState intact so the user can reopen and resume
};

/**
 * Reopen the assessment panel if a session is in progress.
 */
window.reopenAssessmentPanel = function reopenAssessmentPanel() {
  if (!assessmentState.active) return;
  const panel = document.getElementById('assessmentPanel');
  const inputBar = document.getElementById('chatInputBar');
  if (panel) panel.classList.add('active');
  if (inputBar) inputBar.classList.add('assessment-active');
  panel?.scrollIntoView({ behavior: 'smooth', block: 'start' });
};

// ---------------------------------------------------------------------------
// Assessment panel UI helpers
// ---------------------------------------------------------------------------

function setAssessmentPanelState(state) {
  const loading = document.getElementById('assessmentLoading');
  const chat    = document.getElementById('assessmentChat');
  const inputWrap = document.getElementById('assessmentInputWrap');
  const complete  = document.getElementById('assessmentComplete');

  if (loading)  loading.classList.toggle('hidden', state !== 'loading');
  if (chat)     chat.classList.toggle('hidden', state === 'loading');
  if (inputWrap) inputWrap.classList.toggle('hidden', state === 'loading' || state === 'complete');
  if (complete) complete.classList.toggle('hidden', state !== 'complete');
}

function appendAssessmentMessage(text, role) {
  const box = document.getElementById('assessmentChatBox');
  if (!box) return;

  const div = document.createElement('div');
  div.className = `assessment-message ${role}`;

  // Render markdown-lite: bold (**text**), line breaks, bullet points
  div.innerHTML = renderMarkdownLite(text);

  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function setAssessmentTypingIndicator(show) {
  const indicator = document.getElementById('assessmentTyping');
  if (indicator) indicator.classList.toggle('hidden', !show);
}

function renderDomainScores(domainScores) {
  const container = document.getElementById('assessmentDomainScores');
  if (!container) return;

  const html = Object.entries(domainScores)
    .sort((a, b) => (a[1].score ?? 0) - (b[1].score ?? 0))
    .map(([domain, info]) => {
      const score = info.score ?? 0;
      const band = info.band ?? '—';
      const pct = Math.round(((score + 5) / 10) * 100);
      const colour = score < -1 ? '#da1e28' : score < 1 ? '#f1c21b' : '#24a148';
      return `
        <div class="domain-score-row">
          <span class="domain-name">${domain}</span>
          <div class="domain-bar-wrap">
            <div class="domain-bar" style="width:${pct}%;background:${colour}"></div>
          </div>
          <span class="domain-band">${score >= 0 ? '+' : ''}${score.toFixed(1)} ${band}</span>
        </div>`;
    }).join('');

  container.innerHTML = html || '<p class="no-scores">Scores will appear as you complete each domain.</p>';
}

/**
 * Minimal markdown renderer: bold, line breaks, bullet lists.
 * Kept intentionally small — no external dependency.
 */
function renderMarkdownLite(text) {
  if (!text) return '';
  const links = [];
  text = text.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (m, label, url) => {
    links.push({ label, url });
    return `@@LINK${links.length - 1}@@`;
  });
  return text
    // Escape HTML first
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    // Bold **text**
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    // Bullet lines starting with •, -, or *
    .replace(/^[•\-\*] (.+)$/gm, '<li>$1</li>')
    // Wrap consecutive <li> in <ul>
    .replace(/(<li>.*<\/li>(\n|$))+/g, m => `<ul>${m}</ul>`)
    // Horizontal rule ---
    .replace(/^---$/gm, '<hr>')
    // Double newlines → paragraph breaks
    .replace(/\n\n/g, '</p><p>')
    // Single newlines → <br>
    .replace(/\n/g, '<br>')
    // Restore markdown links as clickable anchors
    .replace(/@@LINK(\d+)@@/g, (m, i) => {
      const l = links[+i];
      return l ? `<a href="${l.url}" target="_blank" rel="noopener">${l.label}</a>` : m;
    })
    // Wrap in paragraph
    .replace(/^/, '<p>').replace(/$/, '</p>');
}

// ---------------------------------------------------------------------------
// Base64URL helpers
// ---------------------------------------------------------------------------
function base64UrlToBuffer(b64url) {
  let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const raw = atob(b64);
  const buf = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
  return buf.buffer;
}

function bufferToBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let str = '';
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  // Enter key sends message
  document.getElementById('messageInput').addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  });

  // Enter key sends assessment turn
  const asmtInput = document.getElementById('assessmentInput');
  if (asmtInput) {
    asmtInput.addEventListener('keydown', e => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendAssessmentMessage();
      }
    });
  }

  // Show/hide "Resume Assessment" button based on panel visibility
  const assessmentPanelEl = document.getElementById('assessmentPanel');
  const resumeBtn = document.getElementById('resumeAssessmentBtn');
  if (assessmentPanelEl && resumeBtn) {
    const observer = new MutationObserver(() => {
      const isOpen = assessmentPanelEl.classList.contains('active');
      const isActive = assessmentState?.active;
      resumeBtn.classList.toggle('visible', isActive && !isOpen);
    });
    observer.observe(assessmentPanelEl, { attributes: true, attributeFilter: ['class'] });
  }

  // Restore session if token exists
  const savedToken = localStorage.getItem('dvly_access_token');
  const savedUser  = localStorage.getItem('dvly_user');
  if (savedToken && savedUser) {
    try {
      const u = JSON.parse(savedUser);
      currentUser = { ...u, email: u.email, sub: u.sub, accessToken: savedToken, idToken: u.idToken ?? null };
      showChatView();
    } catch {
      showLoginView();
    }
  } else {
    showLoginView();
  }
});

