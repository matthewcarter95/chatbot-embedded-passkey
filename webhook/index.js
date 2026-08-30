'use strict';

/**
 * DVLY Solutions — DocuSeal Webhook Handler
 *
 * Standalone Lambda that receives DocuSeal webhook notifications
 * (form.completed / submission.completed) and updates the client's
 * HubSpot contact record with their signed MNDA details.
 *
 * Invoked via API Gateway HTTP API (AWS_PROXY integration).
 */

const crypto = require('crypto');
const axios = require('axios');

const HUBSPOT_ACCESS_TOKEN = process.env.HUBSPOT_ACCESS_TOKEN || '';
const DOCUSEAL_WEBHOOK_SECRET = process.env.DOCUSEAL_WEBHOOK_SECRET || '';

// ---------------------------------------------------------------------------
// Webhook signature verification (DocuSeal HMAC-SHA256)
// Header: X-Docuseal-Signature = `${timestamp}.${signature}`
// Signed content: `${timestamp}.${rawBody}`
// ---------------------------------------------------------------------------
function verifyDocuSealSignature(rawBody, signatureHeader) {
  if (!DOCUSEAL_WEBHOOK_SECRET) return false;
  if (!signatureHeader) return false;

  const [timestamp, signature] = String(signatureHeader).split('.', 2);
  if (!timestamp || !signature) return false;

  // Reject stale requests (5 minute tolerance)
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;

  const expected = crypto
    .createHmac('sha256', DOCUSEAL_WEBHOOK_SECRET)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');

  return (
    expected.length === signature.length &&
    crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(signature, 'hex'))
  );
}

// ---------------------------------------------------------------------------
// HubSpot helpers
// ---------------------------------------------------------------------------
async function findContactByEmail(email) {
  try {
    const res = await axios.post(
      'https://api.hubapi.com/crm/v3/objects/contacts/search',
      {
        filterGroups: [{ filters: [{ propertyName: 'email', operator: 'EQ', value: email }] }],
        properties: ['email', 'firstname', 'lastname', 'company', 'lifecyclestage', 'hs_lead_status']
      },
      {
        headers: {
          Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`,
          'Content-Type': 'application/json'
        }
      }
    );
    if (res.data?.results?.length) return res.data.results[0];
    return null;
  } catch (err) {
    console.error('HubSpot search error:', err.response?.data || err.message);
    return null;
  }
}

async function updateContact(contactId, properties) {
  const res = await axios.patch(
    `https://api.hubapi.com/crm/v3/objects/contacts/${contactId}`,
    { properties },
    {
      headers: {
        Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`,
        'Content-Type': 'application/json'
      }
    }
  );
  return res.data;
}

async function createNote(contactId, noteHtml) {
  const res = await axios.post(
    'https://api.hubapi.com/crm/v3/objects/notes',
    {
      properties: {
        hs_timestamp: new Date().toISOString(),
        hs_note_body: noteHtml
      },
      associations: [
        {
          to: { id: String(contactId) },
          types: [{ associationCategory: 'HUBSPOT_DEFINED', associationTypeId: 202 }]
        }
      ]
    },
    {
      headers: {
        Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`,
        'Content-Type': 'application/json'
      }
    }
  );
  return res.data;
}

// ---------------------------------------------------------------------------
// Company name derivation
// ---------------------------------------------------------------------------

// Common personal/webmail domains — never treat these as a company.
const PERSONAL_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'ymail.com', 'outlook.com', 'hotmail.com',
  'live.com', 'msn.com', 'icloud.com', 'me.com', 'mac.com', 'aol.com', 'protonmail.com',
  'proton.me', 'zoho.com', 'gmx.com', 'fastmail.com', 'yandex.com', 'mail.com'
]);

const COMPANY_SUFFIXES = /\b(?:inc|inc\.|llc|llc\.|ltd|ltd\.|limited|corp|corp\.|corporation|co|co\.|company|gmbh|b\.?v\.?|p\.?l\.?c\.?|pty|s\.?a\.?r\.?l\.?|s\.?a\.?|plc|ag|d\.?o\.?o\.?|kg|s\.?l\.?)\b\.?\s*$/i;

function domainFromEmail(email) {
  const at = String(email || '').lastIndexOf('@');
  return at >= 0 ? String(email).slice(at + 1).toLowerCase() : null;
}

function baseDomain(domain) {
  if (!domain) return null;
  // For multi-part public suffixes handle common ones (co.uk etc.); otherwise take last two labels.
  const labels = domain.split('.');
  if (labels.length >= 3 && ['co', 'com', 'org', 'net', 'gov', 'ac', 'edu'].includes(labels[labels.length - 2])) {
    return labels.slice(-3).join('.');
  }
  return labels.slice(-2).join('.');
}

function companyFromDomain(domain) {
  if (!domain) return null;
  if (PERSONAL_DOMAINS.has(domain)) return null;
  // Take the leftmost meaningful label, title-case it, and drop the TLD.
  const labels = domain.split('.');
  const name = labels.slice(0, -1).map(part => part.charAt(0).toUpperCase() + part.slice(1)).join('');
  return name || null;
}

function cleanCompanyName(raw) {
  if (!raw) return null;
  const cleaned = String(raw).trim().replace(/\s+/g, ' ');
  // Strip trailing inc/llc/etc for the canonical base name, but keep the option to show variants
  const withoutSuffix = cleaned.replace(COMPANY_SUFFIXES, '').trim();
  return withoutSuffix || cleaned;
}

/**
 * Prefer the company name typed into the MNDA; fall back to an email-domain guess.
 */
function resolveCompanyName(mndaCompanyName, email) {
  const fromMnda = mndaCompanyName ? cleanCompanyName(mndaCompanyName) : null;
  if (fromMnda) return { name: fromMnda, source: 'mnda', original: mndaCompanyName };

  const domain = domainFromEmail(email);
  const fromDomain = companyFromDomain(domain);
  if (fromDomain) return { name: fromDomain, source: 'domain', domain };

  return { name: null, source: 'none', domain };
}

// ---------------------------------------------------------------------------
// HubSpot Company object helpers (requires crm.objects.companies.read/write scope)
// ---------------------------------------------------------------------------

async function findCompanyByNameOrDomain(name, domain) {
  try {
    const filters = [];
    if (name) filters.push({ propertyName: 'name', operator: 'EQ', value: name });
    if (domain) filters.push({ propertyName: 'domain', operator: 'EQ', value: baseDomain(domain) });
    if (!filters.length) return null;
    const res = await axios.post(
      'https://api.hubapi.com/crm/v3/objects/companies/search',
      {
        filterGroups: [{ filters }],
        limit: 5
      },
      {
        headers: {
          Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`,
          'Content-Type': 'application/json'
        }
      }
    );
    if (res.data?.results?.length) return res.data.results[0];
    return null;
  } catch (err) {
    console.warn('Company search unavailable:', err.response?.data?.message || err.message);
    return { __unavailable: true };
  }
}

async function createCompany({ name, domain, mndaDate }) {
  const properties = { name };
  if (domain) properties.domain = baseDomain(domain);
  if (mndaDate) properties.mnda_signed_date = new Date(mndaDate).getTime();
  const res = await axios.post(
    'https://api.hubapi.com/crm/v3/objects/companies',
    { properties },
    {
      headers: {
        Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`,
        'Content-Type': 'application/json'
      }
    }
  );
  return res.data;
}

async function updateCompany(companyId, properties) {
  const res = await axios.patch(
    `https://api.hubapi.com/crm/v3/objects/companies/${companyId}`,
    { properties },
    {
      headers: {
        Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`,
        'Content-Type': 'application/json'
      }
    }
  );
  return res.data;
}

// associationTypeId 440 = Company to Contact (HUBSPOT_DEFINED)
async function associateCompanyToContact(companyId, contactId) {
  const res = await axios.put(
    `https://api.hubapi.com/crm/v3/objects/companies/${companyId}/associations/contacts/${contactId}/440`,
    {},
    {
      headers: {
        Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`
      }
    }
  );
  return res.data;
}

async function createCompanyNote(companyId, noteHtml) {
  const res = await axios.post(
    'https://api.hubapi.com/crm/v3/objects/notes',
    {
      properties: { hs_timestamp: new Date().toISOString(), hs_note_body: noteHtml },
      associations: [
        {
          to: { id: String(companyId) },
          types: [{ associationCategory: 'HUBSPOT_DEFINED', associationTypeId: 343 }] // Note to Company
        }
      ]
    },
    {
      headers: {
        Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`,
        'Content-Type': 'application/json'
      }
    }
  );
  return res.data;
}


function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;')
    .replace(/\n/g, '<br/>');
}

function extractValues(values) {
  const map = {};
  if (!values) return map;
  // Value can be an array of {field,value} OR a flat object {field: value}
  if (Array.isArray(values)) {
    for (const v of values) {
      if (v && v.field) map[v.field] = v.value;
    }
  } else if (typeof values === 'object') {
    for (const [k, v] of Object.entries(values)) {
      map[k] = v;
    }
  }
  return map;
}

// ---------------------------------------------------------------------------
// Main handler (API Gateway HTTP API Lambda proxy event)
// ---------------------------------------------------------------------------
exports.handler = async (event) => {
  const rawBody = event.isBase64Encoded
    ? Buffer.from(event.body || '', 'base64').toString('utf8')
    : (event.body || '');

  const headers = event.headers || {};
  const signatureHeader =
    headers['x-docuseal-signature'] ||
    headers['X-Docuseal-Signature'] ||
    (headers.xDocusealSignature);

  // 1. Verify webhook signature
  if (!verifyDocuSealSignature(rawBody, signatureHeader)) {
    console.warn('DocuSeal webhook signature verification failed');
    return { statusCode: 401, body: JSON.stringify({ ok: false, error: 'Invalid signature' }) };
  }

  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch (e) {
    return { statusCode: 400, body: JSON.stringify({ ok: false, error: 'Invalid JSON body' }) };
  }

  // 2. Only process signed submissions
  const eventType = payload.event_type;
  if (!['form.completed', 'submission.completed'].includes(eventType)) {
    // Acknowledge other events (viewed/started/declined) so DocuSeal stops retrying
    console.log(`Ignoring event type: ${eventType}`);
    return { statusCode: 200, body: JSON.stringify({ ok: true, ignored: eventType }) };
  }

  const data = payload.data || {};

  // DocuSeal sends two shapes for completion:
  //  - form.completed:        dispatched per-submitter with data.email / data.values / data.documents
  //  - submission.completed:  dispatched once all submitters finish, emails under data.submitters[]
  // Normalize both into a single per-client record.
  const submitterRecords = Array.isArray(data.submitters) ? data.submitters : [];
  const clientSubmitter =
    submitterRecords.find(s => s.role && String(s.role).toLowerCase() === 'client') ||
    submitterRecords.find(s => s.role && String(s.role).toLowerCase().includes('client')) ||
    (submitterRecords.length === 1 ? submitterRecords[0] : null);

  // If this is a per-submitter event (data.email present), use it directly when it is the client.
  const email = data.email || clientSubmitter?.email || null;
  if (!email) {
    console.warn('No client email in completed submission payload', {
      event: eventType,
      submitters: submitterRecords.map(s => ({ role: s.role, email: s.email }))
    });
    return { statusCode: 200, body: JSON.stringify({ ok: true, ignored: 'no-client-email' }) };
  }

  // For submission.completed, skip if it fired for a purely internal role and no client exists.
  if (clientSubmitter && (!data.email)) {
    // Only proceed when the client actually completed.
    if (clientSubmitter.status && clientSubmitter.status !== 'completed') {
      console.log(`Client submitter not yet completed: ${clientSubmitter.status}`);
      return { statusCode: 200, body: JSON.stringify({ ok: true, ignored: `client-status:${clientSubmitter.status}` }) };
    }
  } else if (data.role && String(data.role).toLowerCase() !== 'client') {
    // Per-submitter event for a non-client role (e.g. provider) — skip
    console.log(`Ignoring non-client role: ${data.role}`);
    return { statusCode: 200, body: JSON.stringify({ ok: true, ignored: `role:${data.role}` }) };
  }

  // Pull values/documents from the right source depending on the payload shape.
  const source = clientSubmitter || data;
  const values = extractValues(source.values || data.values);
  const clientName = values.ClientName || source.name;
  const clientTitle = values.ClientTitle;
  const clientCompany = values.ClientCompany;
  const clientSignatureDate = values.ClientSignatureDate;
  const signatureUrl = values.ClientSignature;

  // Parse name into first/last
  let firstname;
  let lastname;
  if (clientName) {
    const parts = String(clientName).trim().split(/\s+/);
    firstname = parts[0];
    lastname = parts.slice(1).join(' ') || undefined;
  }

  // MNDA document URL — prefer the signed submission document, fall back to submitter docs
  let document = null;
  const docList = (clientSubmitter && Array.isArray(clientSubmitter.documents) && clientSubmitter.documents.length)
    ? clientSubmitter.documents
    : (Array.isArray(data.documents) ? data.documents : []);
  if (docList.length) document = docList[0];

  // Submission URL — resolve across the various payload shapes
  const submissionUrl =
    data.submission_url ||
    data.submission?.url ||
    clientSubmitter?.submission_url ||
    (Array.isArray(data.submissions) ? data.submissions[0]?.url : null) ||
    null;

  // Resolve company name: prefer MNDA, fall back to email-domain guess.
  const companyName = resolveCompanyName(clientCompany, email);
  const mndaDate = clientSignatureDate || null;

  // The signed MNDA (the document that IS the legal agreement) is authoritative for the
  // company record's MNDA status. We set mnda_in_place=true and mnda_signed_date on the
  // HubSpot Company object (when companies scope + property exist), and associate the contact.
  const companyPropsEnabled = process.env.HUBSPOT_COMPANIES_ENABLED === 'true';
  const companySecurityEnabled = process.env.HUBSPOT_MNDA_DATE_ENABLED === 'true';

  try {
    // 1. Ensure contact exists (needed as the anchor/association point)
    const contact = await findContactByEmail(email);
    let contactId;
    if (contact) {
      contactId = contact.id;
      const props = {};
      if (firstname) props.firstname = firstname;
      if (lastname) props.lastname = lastname;
      if (clientTitle) props.jobtitle = clientTitle;
      if (companyName.name) props.company = companyName.name;
      await updateContact(contactId, props);
    } else {
      console.warn(`No HubSpot contact found for ${email} — creating one`);
      const createRes = await axios.post(
        'https://api.hubapi.com/crm/v3/objects/contacts',
        {
          properties: {
            email,
            ...(firstname ? { firstname } : {}),
            ...(lastname ? { lastname } : {}),
            ...(companyName.name ? { company: companyName.name } : {}),
            ...(clientTitle ? { jobtitle: clientTitle } : {}),
            hs_lead_status: 'OPEN',
            lifecyclestage: 'lead',
            acquisition_channel: 'DVLY Solutions Chatbot'
          }
        },
        {
          headers: {
            Authorization: `Bearer ${HUBSPOT_ACCESS_TOKEN}`,
            'Content-Type': 'application/json'
          }
        }
      );
      contactId = createRes.data.id;
    }

    // 2. Record MNDA status on the HubSpot Company object (if enabled + scoped)
    let companyId = null;
    let companyCount = 0;
    if (companyPropsEnabled) {
      let company = companyName.name
        ? await findCompanyByNameOrDomain(companyName.name, companyName.domain)
        : null;
      if (company && !company.__unavailable) {
        companyId = company.id;
        const props = {};
        if (companyName.domain) props.domain = baseDomain(companyName.domain);
        if (companySecurityEnabled && mndaDate) props.mnda_signed_date = new Date(mndaDate).getTime();
        if (Object.keys(props).length) await updateCompany(companyId, props);
      } else if (companyName.name && (!company || company.__unavailable !== true)) {
        try {
          const created = await createCompany({
            name: companyName.name,
            domain: companyName.domain,
            mndaDate: companySecurityEnabled ? mndaDate : null
          });
          companyId = created.id;
          companyCount = 1;
        } catch (e) {
          // Match attempt may have failed (e.g. wrong name); try creating even if search errored
          console.warn('Company create attempt failed:', e.response?.data?.message || e.message);
        }
      }

      if (companyId) {
        await associateCompanyToContact(companyId, contactId).catch(
          e => console.warn('Company-contact associate failed:', e.response?.data?.message || e.message)
        );
      }
    } else {
      // Fallback: companies scope not yet enabled — still set string on contact (done above)
      console.log('HUBSPOT_COMPANIES_ENABLED=false — skipping HubSpot Company object');
    }

    // 3. Attach the MNDA note. On the contact always; on the company when available.
    const noteHtml = buildNoteHtml({
      clientName, clientTitle, clientCompany: companyName.name, clientSignatureDate,
      signatureUrl, documentName: document?.name, documentUrl: document?.url, submissionUrl
    });
    await createNote(contactId, noteHtml).catch(e => console.error('Contact note error:', e.message));
    if (companyId) {
      await createCompanyNote(companyId, noteHtml).catch(e => console.error('Company note error:', e.message));
    }

    return {
      statusCode: 200,
      body: JSON.stringify({ ok: true, contactId, companyId, companyCount, created: !contact })
    };
  } catch (err) {
    console.error('HubSpot update error:', err.response?.data || err.message);
    return {
      statusCode: 500,
      body: JSON.stringify({ ok: false, error: 'Failed to update HubSpot' })
    };
  }
};

function buildNoteHtml({
  clientName, clientTitle, clientCompany, clientSignatureDate, signatureUrl,
  documentName, documentUrl, submissionUrl
}) {
  let body = '<h3>✍️ MNDA Signed (DocuSeal)</h3>';
  body += '<ul>';
  if (clientName) body += `<li><b>Signer:</b> ${escapeHtml(clientName)}</li>`;
  if (clientTitle) body += `<li><b>Title:</b> ${escapeHtml(clientTitle)}</li>`;
  if (clientCompany) body += `<li><b>Company:</b> ${escapeHtml(clientCompany)}</li>`;
  if (clientSignatureDate) body += `<li><b>Signed date:</b> ${escapeHtml(clientSignatureDate)}</li>`;
  if (signatureUrl) body += `<li><b>Signature:</b> <a href="${escapeHtml(signatureUrl)}" target="_blank">view</a></li>`;
  if (documentUrl) body += `<li><b>Signed MNDA:</b> <a href="${escapeHtml(documentUrl)}" target="_blank">${escapeHtml(documentName || 'download PDF')}</a></li>`;
  if (submissionUrl) body += `<li><b>Submission:</b> <a href="${escapeHtml(submissionUrl)}" target="_blank">open</a></li>`;
  body += '</ul>';
  return body;
}
