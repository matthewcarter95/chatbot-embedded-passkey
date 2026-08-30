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

/**
 * Normalize a name/domain label for fuzzy comparison: lowercase, drop punctuation,
 * spaces and common company suffixes so "Aero-Fabrics LLC", "aerofabrics.io" and
 * "Aerofabrics Inc" all collapse to "aerofabrics".
 */
function normalizeForMatch(raw) {
  if (!raw) return '';
  return String(raw)
    .toLowerCase()
    .replace(COMPANY_SUFFIXES, '')
    .replace(/[^a-z0-9]/gi, '')
    .replace(/\s+/g, '')
    .trim();
}

function cleanCompanyName(raw) {
  if (!raw) return null;
  const cleaned = String(raw).trim().replace(/\s+/g, ' ');
  // Strip trailing inc/llc/etc for the canonical base name
  return cleaned.replace(COMPANY_SUFFIXES, '').trim() || cleaned;
}

/**
 * Extract the meaningful label(s) of an email domain for matching, e.g.
 * "jane.co.uk@acme" -> "acme.co.uk"/token "acme"; personal/social domains -> null.
 */
function domainTokensForMatch(domain) {
  if (!domain) return [];
  const labels = domain.split('.');
  const publicSuffixLen =
    labels.length >= 3 && ['co', 'com', 'org', 'net', 'gov', 'ac', 'edu'].includes(labels[labels.length - 2])
      ? 2
      : 1;
  const domainToken = labels[labels.length - 1 - publicSuffixLen] || '';
  const tokens = new Set(domainToken ? [normalizeForMatch(domainToken)] : []);
  // Also index registered domain portion (e.g. acme.co.uk -> "acmeco")
  const base = normalizeForMatch(baseDomain(domain) || domain);
  if (base && base.length > 2) tokens.add(base);
  return [...tokens];
}

/**
 * Decide whether the signer's email domain corresponds to the company named in the
 * MNDA. Returns { domainMatched, personal, mndaName, domainToken, tokens }.
 */
function evaluateCompanyMatch(mndaCompanyName, email) {
  const mndaName = mndaCompanyName ? cleanCompanyName(mndaCompanyName) : null;
  const domain = domainFromEmail(email);
  const personal = !!(domain && PERSONAL_DOMAINS.has(domain));

  if (personal || !domain || !mndaName) {
    return { matched: false, personal, mndaName, domain, tokens: [], reason: personal ? 'personal-domain' : 'no-company-key' };
  }

  const tokens = domainTokensForMatch(domain);
  const companyNorm = normalizeForMatch(mndaName);
  // Match if any domain token appears inside the normalized company name, or the
  // normalized company name appears inside a domain token (handles gTLD prefixes).
  const matched = companyNorm.length >= 2 && tokens.some(t =>
    t.length >= 3 && (companyNorm.includes(t) || t.includes(companyNorm))
  );

  return { matched, personal, mndaName, domain, tokens, companyNorm, reason: matched ? 'matched' : 'domain-mismatch' };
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
  if (mndaDate) {
    // A signed date always implies the NDA is in place; keep the two in lockstep.
    properties.mnda_in_place = 'true';
    properties.mnda_signed_date = new Date(mndaDate).getTime();
  }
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

// Create Company->Contact association (v3 batch create; associationTypeId 440 = company_to_contact)
async function associateCompanyToContact(companyId, contactId) {
  const res = await axios.post(
    'https://api.hubapi.com/crm/v3/associations/company/contact/batch/create',
    {
      inputs: [
        { from: { id: String(companyId) }, to: { id: String(contactId) }, type: 'company_to_contact' }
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

async function createCompanyNote(companyId, noteHtml) {
  const res = await axios.post(
    'https://api.hubapi.com/crm/v3/objects/notes',
    {
      properties: { hs_timestamp: new Date().toISOString(), hs_note_body: noteHtml },
      associations: [
        {
          to: { id: String(companyId) },
          types: [{ associationCategory: 'HUBSPOT_DEFINED', associationTypeId: 190 }] // Note to Company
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

  // Evaluate the email-domain <-> MNDA-company firewall. We only build a HubSpot
  // Company object when the signer's email domain credibly matches the company named
  // in the MNDA. Otherwise (social/personal email, or a domain mismatch) the MNDA is
  // recorded on the contact record only.
  const mndaDate = clientSignatureDate || null;
  const companyMatch = evaluateCompanyMatch(clientCompany, email);
  const companyPropsEnabled = process.env.HUBSPOT_COMPANIES_ENABLED === 'true';
  const companySecurityEnabled = process.env.HUBSPOT_MNDA_DATE_ENABLED === 'true';
  const buildCompany = companyPropsEnabled && companyMatch.matched && !!companyMatch.mndaName;

  console.log(
    `MNDA company eval: matched=${companyMatch.matched} reason=${companyMatch.reason} ` +
    `company="${companyMatch.mndaName}" domain=${companyMatch.domain} -> buildCompany=${buildCompany}`
  );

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
      if (buildCompany && companyMatch.mndaName) props.company = companyMatch.mndaName;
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
            ...(buildCompany && companyMatch.mndaName ? { company: companyMatch.mndaName } : {}),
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

    // 2. Build the HubSpot Company object + MNDA status, ONLY on a verified domain match.
    let companyId = null;
    let companyCount = 0;
    if (buildCompany) {
      const mndaName = companyMatch.mndaName;
      const domain = companyMatch.domain;
      let company = await findCompanyByNameOrDomain(mndaName, domain);
      if (company && !company.__unavailable) {
        companyId = company.id;
        const props = {};
        if (domain) props.domain = baseDomain(domain);
        if (companySecurityEnabled && mndaDate) {
          // Signed date always implies NDA-in-place; keep the two properties in lockstep.
          props.mnda_in_place = 'true';
          props.mnda_signed_date = new Date(mndaDate).getTime();
        }
        if (Object.keys(props).length) await updateCompany(companyId, props);
      } else if (!company) {
        // No existing company found — create one.
        try {
          const created = await createCompany({
            name: mndaName,
            domain,
            mndaDate: companySecurityEnabled ? mndaDate : null
          });
          companyId = created.id;
          companyCount = 1;
        } catch (e) {
          console.warn('Company create attempt failed:', e.response?.data?.message || e.message);
        }
      } else {
        // Search errored (e.g. scope/network) — best-effort direct create.
        console.warn('Company search unavailable; attempting direct create');
        try {
          const created = await createCompany({
            name: mndaName,
            domain,
            mndaDate: companySecurityEnabled ? mndaDate : null
          });
          if (created.id) {
            companyId = created.id;
            companyCount = 1;
          }
        } catch (e) {
          console.warn('Company direct create failed:', e.response?.data?.message || e.message);
        }
      }

      if (companyId) {
        await associateCompanyToContact(companyId, contactId).catch(
          e => console.warn('Company-contact associate failed:', e.response?.data?.message || e.message)
        );
      }
    } else {
      console.log(
        `MNDA recorded on contact only (buildCompany=false; reason=${companyMatch.reason}); ` +
        'no HubSpot Company object created.'
      );
    }

    // 3. Attach the MNDA note. On the contact always; on the company when one was created.
    const noteHtml = buildNoteHtml({
      clientName, clientTitle, clientCompany: companyMatch.mndaName || clientCompany, clientSignatureDate,
      signatureUrl, documentName: document?.name, documentUrl: document?.url, submissionUrl
    });
    await createNote(contactId, noteHtml).catch(e => console.error('Contact note error:', e.message));
    if (companyId) {
      await createCompanyNote(companyId, noteHtml).catch(e => console.error('Company note error:', e.message));
    }

    return {
      statusCode: 200,
      body: JSON.stringify({ ok: true, contactId, companyId, companyCount, created: !contact, buildCompany })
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
