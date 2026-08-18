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
  const email = prompt('Enter your email address:');
  if (!email) return;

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
  const email = prompt('Enter your email address:');
  if (!email) return;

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
        history: conversationHistory.slice(0, -1) // prior turns only
      })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Chat error');

    let reply = data.response;

    // Check for meeting scheduling trigger
    const hasMeetingTrigger = reply.includes('[SCHEDULE_MEETING]');
    reply = reply.replace(/\[SCHEDULE_MEETING\]/g, '').trim();

    conversationHistory.push({ role: 'assistant', content: reply });
    appendMessage(reply, 'assistant');

    // Auto-open inline meeting scheduler when AI detects scheduling intent
    if (hasMeetingTrigger) {
      setTimeout(() => showInlineScheduler(), 500);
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
  currentUser = { email, sub: tokenData.user_id ?? tokenData.sub, accessToken };
  localStorage.setItem('dvly_access_token', accessToken);
  localStorage.setItem('dvly_user', JSON.stringify({ email, sub: currentUser.sub }));
  showChatView();
}

function showChatView() {
  document.getElementById('loginView').classList.add('hidden');
  document.getElementById('chatView').classList.remove('hidden');
  document.getElementById('userInfo').textContent = currentUser?.email ?? '';
}

function showLoginView() {
  document.getElementById('chatView').classList.add('hidden');
  document.getElementById('loginView').classList.remove('hidden');
  document.getElementById('chatBox').innerHTML = '';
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
  const modal = document.getElementById('meetingModal');
  const formStep = document.getElementById('meetingFormStep');
  const schedulerStep = document.getElementById('meetingSchedulerStep');
  const statusEl = document.getElementById('meetingStatus');
  const footer = document.getElementById('meetingModalFooter');
  const submitBtn = document.getElementById('submitMeetingBtn');
  const embed = document.getElementById('meetingSchedulerEmbed');

  statusEl.textContent = '';
  statusEl.style.color = 'inherit';
  formStep.classList.remove('hidden');
  schedulerStep.classList.add('hidden');
  footer.classList.remove('hidden');
  submitBtn.disabled = false;
  submitBtn.textContent = 'Continue to Scheduling';
  embed.innerHTML = '';

  const emailInput = document.getElementById('meetingEmail');
  if (currentUser?.email) {
    emailInput.value = currentUser.email;
  }

  modal.classList.remove('hidden');
};

window.closeMeetingModal = function closeMeetingModal() {
  document.getElementById('meetingModal').classList.add('hidden');
  document.getElementById('meetingSchedulerEmbed').innerHTML = '';
};

window.submitMeetingSummary = async function submitMeetingSummary() {
  const email = document.getElementById('meetingEmail').value.trim();
  const statusEl = document.getElementById('meetingStatus');
  const submitBtn = document.getElementById('submitMeetingBtn');

  if (!email) {
    statusEl.style.color = '#da1e28';
    statusEl.textContent = 'Please enter a valid work email.';
    return;
  }

  submitBtn.disabled = true;
  submitBtn.textContent = 'Opening scheduler...';
  statusEl.textContent = '';

  try {
    // Show the scheduler step immediately
    const formStep = document.getElementById('meetingFormStep');
    const schedulerStep = document.getElementById('meetingSchedulerStep');
    const footer = document.getElementById('meetingModalFooter');
    const embed = document.getElementById('meetingSchedulerEmbed');

    formStep.classList.add('hidden');
    schedulerStep.classList.remove('hidden');
    footer.classList.add('hidden');

    // Save summary in background — don't block the scheduler
    if (conversationHistory.length > 0) {
      const headers = { 'Content-Type': 'application/json' };
      if (currentUser?.accessToken) {
        headers['Authorization'] = `Bearer ${currentUser.accessToken}`;
      }
      fetch(`${API_BASE}/api/meeting-summary`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ email, conversationHistory })
      }).catch(() => {});
    }

    // Render the HubSpot meeting scheduler widget
    function renderWidget() {
      embed.innerHTML = '';
      if (window.HubSpotMeetingsWidget) {
        window.HubSpotMeetingsWidget.create({
          region: 'na2',
          slug: 'matthew-keith-carter',
          target: '#meetingSchedulerEmbed'
        });
      }
    }

    if (window.HubSpotMeetingsWidget) {
      renderWidget();
    } else {
      embed.innerHTML = '<div style="padding:20px;text-align:center;color:var(--muted);">Loading scheduler...</div>';
      const script = document.createElement('script');
      script.src = 'https://meetings-na2.hubspot.com/matthew-keith-carter/meetings-loader.js';
      script.onload = function() {
        let attempts = 0;
        function tryRender() {
          if (window.HubSpotMeetingsWidget) {
            renderWidget();
          } else if (attempts < 10) {
            attempts++;
            setTimeout(tryRender, 300);
          } else {
            embed.innerHTML = '<div style="padding:20px;text-align:center;color:#da1e28;">Failed to load calendar. Please refresh and try again.</div>';
          }
        }
        tryRender();
      };
      document.body.appendChild(script);
    }

    appendMessage('Please select a time in the calendar above.', 'assistant');
  } catch (err) {
    statusEl.style.color = '#da1e28';
    statusEl.textContent = 'Failed to open scheduler: ' + err.message;
    submitBtn.disabled = false;
    submitBtn.textContent = 'Continue to Scheduling';
  }
};

// ---------------------------------------------------------------------------
// Inline Meeting Scheduler (appears in chat area)
// ---------------------------------------------------------------------------
window.showInlineScheduler = async function showInlineScheduler() {
  const scheduler = document.getElementById('inlineScheduler');
  const embed = document.getElementById('inlineSchedulerEmbed');
  const inputBar = document.getElementById('chatInputBar');

  // Show scheduler, hide text input
  scheduler.classList.add('active');
  inputBar.classList.add('scheduler-active');
  embed.innerHTML = '<div style="padding:20px;text-align:center;color:var(--muted);">Loading calendar...</div>';

  // Save conversation summary in background — don't block the scheduler
  if (currentUser?.email && conversationHistory.length > 0) {
    const headers = { 'Content-Type': 'application/json' };
    if (currentUser.accessToken) {
      headers['Authorization'] = `Bearer ${currentUser.accessToken}`;
    }
    fetch(`${API_BASE}/api/meeting-summary`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ email: currentUser.email, conversationHistory })
    }).catch(() => {});
  }

  // Render the HubSpot meeting scheduler widget
  function renderWidget() {
    embed.innerHTML = '';
    if (window.HubSpotMeetingsWidget) {
      window.HubSpotMeetingsWidget.create({
        region: 'na2',
        slug: 'matthew-keith-carter',
        target: '#inlineSchedulerEmbed'
      });
    }
  }

  if (window.HubSpotMeetingsWidget) {
    renderWidget();
  } else {
    const script = document.createElement('script');
    script.src = 'https://meetings-na2.hubspot.com/matthew-keith-carter/meetings-loader.js';
    script.onload = function() {
      let attempts = 0;
      function tryRender() {
        if (window.HubSpotMeetingsWidget) {
          renderWidget();
        } else if (attempts < 10) {
          attempts++;
          setTimeout(tryRender, 300);
        } else {
          embed.innerHTML = '<div style="padding:20px;text-align:center;color:#da1e28;">Failed to load calendar. Please refresh and try again.</div>';
        }
      }
      tryRender();
    };
    document.body.appendChild(script);
  }

  // Scroll scheduler into view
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
      currentUser = { ...u, accessToken: savedToken };
      showChatView();
    } catch {
      showLoginView();
    }
  } else {
    showLoginView();
  }
});

