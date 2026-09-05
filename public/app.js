'use strict';

const API_BASE = 'https://talk-api.dvlysolutions.com';
const AUTH0_DOMAIN = window.AUTH0_CONFIG?.domain;
const CLIENT_ID = window.AUTH0_CONFIG?.clientId;

let currentUser = null;         // { email, sub, accessToken }
let conversationHistory = [];   // [{ role, content }]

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
    if (!challengeRes.ok) throw new Error(challengeData.error_description || 'Challenge failed');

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
    if (!tokenRes.ok) throw new Error(tokenData.error_description || 'Signup failed');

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
    if (!challengeRes.ok) throw new Error(challengeData.error_description || 'Challenge failed');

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
    if (!tokenRes.ok) throw new Error(tokenData.error_description || 'Login failed');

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
        history: conversationHistory.slice(0, -1) // prior turns only
      })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Chat error');

    let reply = data.response;

    // Check for meeting scheduling trigger
    const hasMeetingTrigger = reply.includes('[SCHEDULE_MEETING]');
    reply = reply.replace(/\[SCHEDULE_MEETING\]/g, '').trim();

    // Check for MNDA / DocuSeal signing trigger
    const hasSigningTrigger = reply.includes('[START_SIGNING]');
    reply = reply.replace(/\[START_SIGNING\]/g, '').trim();

    conversationHistory.push({ role: 'assistant', content: reply });
    appendMessage(reply, 'assistant');

    // Auto-open inline meeting scheduler when AI detects scheduling intent
    if (hasMeetingTrigger) {
      setTimeout(() => showInlineScheduler(), 500);
    }

    // Start MNDA e-sign process when the AI offers one
    if (hasSigningTrigger) {
      setTimeout(() => startMndaSigning(), 500);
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
  div.textContent = text;
  box.appendChild(div);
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

