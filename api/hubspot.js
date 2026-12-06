'use strict';

const axios = require('axios');

// In-memory token cache for Lambda execution lifecycle
let cachedAccessToken = process.env.HUBSPOT_ACCESS_TOKEN || null;
let tokenExpiresAt = 0; // timestamp in ms
let currentRefreshToken = process.env.HUBSPOT_REFRESH_TOKEN || null;

const CLIENT_ID = process.env.HUBSPOT_CLIENT_ID || '71df5cef-7321-4964-b521-fa88f7aae06c';
const CLIENT_SECRET = process.env.HUBSPOT_CLIENT_SECRET || 'c6dcd3b0-8b2c-481b-a6ac-89c6f46f5a56';
const REDIRECT_URI = process.env.HUBSPOT_REDIRECT_URI || 'https://talk-api.dvlysolutions.com/api/hubspot/callback';

const REQUIRED_SCOPES = [
  'crm.objects.contacts.write',
  'crm.objects.contacts.read',
  'crm.objects.leads.write',
  'crm.objects.leads.read',
  'crm.objects.deals.write',
  'crm.objects.deals.read',
  'crm.objects.companies.write',
  'crm.objects.companies.read',
  'crm.objects.notes.write',
  'crm.schemas.contacts.read'
].join(' ');

/**
 * Generate OAuth authorization URL to install the HubSpot app.
 */
function getAuthorizationUrl(state = 'dvly_chatbot_install') {
  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: REQUIRED_SCOPES,
    state
  });
  return `https://app.hubspot.com/oauth/authorize?${params.toString()}`;
}

/**
 * Exchange OAuth authorization code for access & refresh tokens.
 */
async function exchangeAuthorizationCode(code) {
  const params = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
    redirect_uri: REDIRECT_URI,
    code
  });

  const response = await axios.post('https://api.hubapi.com/oauth/v1/token', params.toString(), {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
  });

  const data = response.data;
  cachedAccessToken = data.access_token;
  tokenExpiresAt = Date.now() + ((data.expires_in - 120) * 1000); // 2 min safety margin
  currentRefreshToken = data.refresh_token;

  return data;
}

/**
 * Get a valid access token, refreshing if necessary.
 */
async function getAccessToken() {
  // If an explicit access token (e.g. Private App Token) is provided, use it directly
  if (process.env.HUBSPOT_ACCESS_TOKEN) {
    return process.env.HUBSPOT_ACCESS_TOKEN;
  }

  // If we have a valid unexpired OAuth access token, return it
  if (cachedAccessToken && Date.now() < tokenExpiresAt) {
    return cachedAccessToken;
  }

  // If a refresh token is available, refresh the access token
  const refreshToken = currentRefreshToken || process.env.HUBSPOT_REFRESH_TOKEN;
  if (!refreshToken) {
    throw new Error('HubSpot is not yet authorized. Please authorize via /api/hubspot/install or set HUBSPOT_REFRESH_TOKEN or HUBSPOT_ACCESS_TOKEN.');
  }

  const params = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
    refresh_token: refreshToken
  });

  const response = await axios.post('https://api.hubapi.com/oauth/v1/token', params.toString(), {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
  });

  const data = response.data;
  cachedAccessToken = data.access_token;
  tokenExpiresAt = Date.now() + ((data.expires_in - 120) * 1000);
  if (data.refresh_token) {
    currentRefreshToken = data.refresh_token;
  }

  return cachedAccessToken;
}

/**
 * Search for an existing contact by email in HubSpot CRM.
 */
async function findContactByEmail(email, accessToken) {
  try {
    const res = await axios.post(
      'https://api.hubapi.com/crm/v3/objects/contacts/search',
      {
        filterGroups: [
          {
            filters: [
              {
                propertyName: 'email',
                operator: 'EQ',
                value: email
              }
            ]
          }
        ],
        properties: ['email', 'firstname', 'lastname', 'company', 'phone', 'lifecyclestage', 'hs_lead_status']
      },
      {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        }
      }
    );

    if (res.data?.results && res.data.results.length > 0) {
      return res.data.results[0];
    }
    return null;
  } catch (err) {
    console.error('HubSpot search contact error:', err.response?.data || err.message);
    return null;
  }
}

/**
 * Create or update a Contact in HubSpot.
 */
async function createOrUpdateContact({ email, firstname, lastname, phone, company, message }, accessToken) {
  const existing = await findContactByEmail(email, accessToken);

  const properties = {
    email,
    hs_lead_status: 'OPEN',
    lifecyclestage: 'lead',
    acquisition_channel: 'DVLY Solutions Chatbot'
  };

  if (firstname) properties.firstname = firstname;
  if (lastname) properties.lastname = lastname;
  if (phone) properties.phone = phone;
  if (company) properties.company = company;
  if (message) properties.message = message;

  if (existing) {
    // Update existing contact
    const updateRes = await axios.patch(
      `https://api.hubapi.com/crm/v3/objects/contacts/${existing.id}`,
      { properties },
      {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        }
      }
    );
    return { contactId: existing.id, isNew: false, contact: updateRes.data };
  } else {
    // Create new contact
    const createRes = await axios.post(
      'https://api.hubapi.com/crm/v3/objects/contacts',
      { properties },
      {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        }
      }
    );
    return { contactId: createRes.data.id, isNew: true, contact: createRes.data };
  }
}

/**
 * Format conversation history into HTML for a HubSpot CRM note.
 */
function formatConversationNote(summary, conversationHistory, metadata = {}) {
  let body = `<h3>🤖 DVLY Chatbot Lead Interaction</h3>`;
  
  if (summary) {
    body += `<p><b>Conversation Summary / Intent:</b><br/>${escapeHtml(summary)}</p>`;
  }

  if (metadata.email || metadata.name || metadata.company || metadata.phone) {
    body += `<p><b>Visitor Details:</b><ul>`;
    if (metadata.name) body += `<li><b>Name:</b> ${escapeHtml(metadata.name)}</li>`;
    if (metadata.email) body += `<li><b>Email:</b> ${escapeHtml(metadata.email)}</li>`;
    if (metadata.company) body += `<li><b>Company:</b> ${escapeHtml(metadata.company)}</li>`;
    if (metadata.phone) body += `<li><b>Phone:</b> ${escapeHtml(metadata.phone)}</li>`;
    if (metadata.authStatus) body += `<li><b>Auth Status:</b> ${escapeHtml(metadata.authStatus)}</li>`;
    body += `</ul></p>`;
  }

  if (Array.isArray(conversationHistory) && conversationHistory.length > 0) {
    body += `<hr/><p><b>Chat Transcript:</b></p><div style="font-family: monospace; background:#f9f9f9; padding: 10px; border-radius: 4px;">`;
    for (const msg of conversationHistory) {
      const role = msg.role === 'user' ? '👤 Visitor' : '🤖 DVLY Assistant';
      const text = escapeHtml(msg.content || '');
      body += `<p><b>${role}:</b> ${text}</p>`;
    }
    body += `</div>`;
  }

  return body;
}

function escapeHtml(str) {
  if (!str || typeof str !== 'string') return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;')
    .replace(/\n/g, '<br/>');
}

/**
 * Create a CRM Note and associate it with the Contact.
 */
async function createEngagementNote(contactId, noteHtml, accessToken) {
  const notePayload = {
    properties: {
      hs_timestamp: new Date().toISOString(),
      hs_note_body: noteHtml
    },
    associations: [
      {
        to: { id: contactId },
        types: [
          {
            associationCategory: 'HUBSPOT_DEFINED',
            associationTypeId: 202 // Note to Contact
          }
        ]
      }
    ]
  };

  const res = await axios.post('https://api.hubapi.com/crm/v3/objects/notes', notePayload, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json'
    }
  });

  return res.data;
}

/**
 * Derive the registrable "base" domain from an email, e.g. jane@acme.co.uk -> acme.co.uk,
 * jane@sub.acme.io -> acme.io. Used to match the Company object's `domain` property.
 */
function baseDomain(domain) {
  if (!domain) return null;
  const labels = domain.split('.').filter(Boolean);
  if (labels.length <= 2) return domain;
  // Handle common two-part public suffixes (co.uk, co.nz, com.au, etc.)
  const twoPartSuffixes = new Set(['co.uk', 'com.au', 'co.nz', 'com.sg', 'co.jp', 'org.uk', 'ac.uk', 'gov.uk', 'com.br', 'co.in', 'com.mx', 'co.za', 'com.hk', 'com.cn']);
  const lastTwo = labels.slice(-2).join('.');
  if (twoPartSuffixes.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join('.');
  }
  return labels.slice(-2).join('.');
}

/**
 * Look up a HubSpot Company by email domain and return its MNDA status.
 * mnda_in_place and mnda_signed_date are Company-level custom properties.
 * Returns null when no matching company is found.
 */
async function getCompanyMndaStatus(email) {
  const domain = email && typeof email === 'string'
    ? email.split('@').pop()?.trim().toLowerCase()
    : null;
  if (!domain) return null;

  const accessToken = await getAccessToken();
  const base = baseDomain(domain);

  try {
    const res = await axios.post(
      'https://api.hubapi.com/crm/v3/objects/companies/search',
      {
        filterGroups: [{ filters: [{ propertyName: 'domain', operator: 'EQ', value: base }] }],
        properties: ['name', 'domain', 'mnda_in_place', 'mnda_signed_date'],
        limit: 5
      },
      {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        }
      }
    );

    if (!res.data?.results?.length) return null;

    const company = res.data.results[0];
    const props = company.properties || {};
    return {
      companyName: props.name || null,
      domain: props.domain || base,
      mndaInPlace: props.mnda_in_place === 'true',
      mndaSignedDate: props.mnda_signed_date || null
    };
  } catch (err) {
    console.error('HubSpot getCompanyMndaStatus error:', err.response?.data || err.message);
    return null;
  }
}

/**
 * High-level function: Create/Update Contact + Attach Conversation Context in HubSpot.
 */
async function syncLeadContext({
  email,
  name,
  firstname,
  lastname,
  company,
  phone,
  message,
  summary,
  conversationHistory = [],
  authStatus = 'anonymous'
}) {
  if (!email) {
    throw new Error('Email is required to sync a lead to HubSpot.');
  }

  // Parse name into first/last if provided as single string
  let fName = firstname;
  let lName = lastname;
  if (!fName && name) {
    const parts = name.trim().split(/\s+/);
    fName = parts[0];
    lName = parts.slice(1).join(' ') || undefined;
  }

  const accessToken = await getAccessToken();

  // 1. Create or update contact
  const { contactId, isNew } = await createOrUpdateContact(
    { email, firstname: fName, lastname: lName, phone, company, message },
    accessToken
  );

  // 2. Build note body and attach to contact
  const noteHtml = formatConversationNote(summary || message, conversationHistory, {
    email,
    name: name || [fName, lName].filter(Boolean).join(' '),
    company,
    phone,
    authStatus
  });

  let note = null;
  try {
    note = await createEngagementNote(contactId, noteHtml, accessToken);
  } catch (noteErr) {
    console.error('Failed to create HubSpot engagement note:', noteErr.response?.data || noteErr.message);
  }

  return {
    ok: true,
    contactId,
    noteId: note?.id || null,
    isNew
  };
}

module.exports = {
  CLIENT_ID,
  CLIENT_SECRET,
  REDIRECT_URI,
  getAuthorizationUrl,
  exchangeAuthorizationCode,
  getAccessToken,
  createOrUpdateContact,
  createEngagementNote,
  getCompanyMndaStatus,
  syncLeadContext
};
