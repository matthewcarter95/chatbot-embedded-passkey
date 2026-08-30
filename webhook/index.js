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
  if (!Array.isArray(values)) return map;
  for (const v of values) {
    if (v && v.field) map[v.field] = v.value;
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
  const email = data.email;
  if (!email) {
    console.warn('No email in completed submission payload');
    return { statusCode: 200, body: JSON.stringify({ ok: true, ignored: 'no-email' }) };
  }

  // Only update when the CLIENT submitter completed (skip provider/internal)
  if (data.role && data.role.toLowerCase() !== 'client') {
    console.log(`Ignoring non-client role: ${data.role}`);
    return { statusCode: 200, body: JSON.stringify({ ok: true, ignored: `role:${data.role}` }) };
  }

  const values = extractValues(data.values);
  const clientName = values.ClientName;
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

  // MNDA document URL
  const document =
    Array.isArray(data.documents) && data.documents[0]
      ? data.documents[0]
      : null;

  try {
    const contact = await findContactByEmail(email);
    if (!contact) {
      console.warn(`No HubSpot contact found for ${email} — creating one`);
      // Create the contact so the MNDA data is captured even if it wasn't synced before
      const createRes = await axios.post(
        'https://api.hubapi.com/crm/v3/objects/contacts',
        {
          properties: {
            email,
            ...(firstname ? { firstname } : {}),
            ...(lastname ? { lastname } : {}),
            ...(clientCompany ? { company: clientCompany } : {}),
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
      const contactId = createRes.data.id;

      const noteHtml = buildNoteHtml({
        clientName, clientTitle, clientCompany, clientSignatureDate, signatureUrl,
        documentName: document?.name, documentUrl: document?.url, submissionUrl: data.submission_url
      });
      await createNote(contactId, noteHtml).catch(e => console.error('Note error:', e.message));

      return {
        statusCode: 200,
        body: JSON.stringify({ ok: true, contactId, created: true })
      };
    }

    // 3. Update existing contact with MNDA details
    const properties = {};
    if (firstname) properties.firstname = firstname;
    if (lastname) properties.lastname = lastname;
    if (clientCompany && clientCompany !== '') properties.company = clientCompany;
    if (clientTitle) properties.jobtitle = clientTitle;
    // Optional custom property `mnda_signed_date` — requires the property to exist in HubSpot
    // (create via Settings > CRM > Properties). Enable by setting HUBSPOT_MNDA_DATE_ENABLED=true.
    if (process.env.HUBSPOT_MNDA_DATE_ENABLED === 'true' && clientSignatureDate) {
      properties.mnda_signed_date = new Date(clientSignatureDate).getTime();
    }

    await updateContact(contact.id, properties);

    // 4. Attach a note with signing details + document link
    const noteHtml = buildNoteHtml({
      clientName, clientTitle, clientCompany, clientSignatureDate, signatureUrl,
      documentName: document?.name, documentUrl: document?.url, submissionUrl: data.submission_url
    });
    await createNote(contact.id, noteHtml).catch(e => console.error('Note error:', e.message));

    return {
      statusCode: 200,
      body: JSON.stringify({ ok: true, contactId: contact.id })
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
