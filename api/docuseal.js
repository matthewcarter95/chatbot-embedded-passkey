'use strict';

/**
 * DocuSeal MNDA (Mutual Non-Disclosure Agreement) signing submission.
 *
 * Creates a signing submission on the DocuSeal instance at
 * https://docuseal.dvlysolutions.com via the REST API.
 *
 * The API token is read from a Lambda environment variable (DOCUSEAL_API_TOKEN)
 * — the same pattern already used for HUBSPOT_ACCESS_TOKEN and AUTH0_CLIENT_SECRET.
 * This avoids paying for AWS Secrets Manager for a single static token.
 */

const axios = require('axios');

const DOCUSEAL_BASE = process.env.DOCUSEAL_BASE || 'https://docuseal.dvlysolutions.com';
const DOCUSEAL_API_TOKEN = process.env.DOCUSEAL_API_TOKEN || '';

// Document template versions — decoupled so the code never hardcodes an ID.
// Each env var names the current template version for that document type.
const DOCUMENT_TEMPLATES = {
  MNDA: process.env.MNDA_TEMPLATE_VERSION
};

/**
 * Resolve the DocuSeal template_id for a given document type.
 * Falls back to the legacy DOCUSEAL_MNDA_TEMPLATE_ID env var for the MNDA so
 * earlier deployments keep working until the new variable is set.
 */
function templateIdFor(documentType) {
  const id = DOCUMENT_TEMPLATES[documentType];
  if (id && String(id).trim() !== '') return Number(id);
  if (documentType === 'MNDA' && process.env.DOCUSEAL_MNDA_TEMPLATE_ID) {
    return Number(process.env.DOCUSEAL_MNDA_TEMPLATE_ID);
  }
  return null;
}

/**
 * Create a signing submission.
 *
 * @param {object} opts
 * @param {'MNDA'} [opts.documentType] - Which template to use (only MNDA for now)
 * @param {string} opts.clientEmail - Client submitter email (from Auth0 id_token)
 * @param {string} [opts.clientName] - Client submitter display name
 * @returns {Promise<{submission_id: string, url: string}|object>}
 */
async function createSubmission({ documentType = 'MNDA', clientEmail, clientName = '' }) {
  if (!DOCUSEAL_API_TOKEN) {
    throw new Error('DOCUSEAL_API_TOKEN is not configured on the Lambda');
  }
  const templateId = templateIdFor(documentType);
  if (templateId === null) {
    throw new Error(`No template configured for document type "${documentType}"`);
  }
  if (!clientEmail || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(clientEmail)) {
    throw new Error('A valid client email is required to start a submission');
  }

  const submitters = [
    {
      role: 'Client',
      email: clientEmail
    },
    {
      name: 'Matthew Carter',
      role: 'Provider (Dvly Solutions)',
      email: 'matt.carter@dvlysolutions.com'
    }
  ];
  if (clientName) submitters[0].name = clientName;

  const payload = {
    template_id: templateId,
    order: 'preserved',
    submitters
  };

  const response = await axios.post(
    `${DOCUSEAL_BASE}/api/submissions`,
    payload,
    {
      headers: {
        'X-Auth-Token': DOCUSEAL_API_TOKEN,
        'Content-Type': 'application/json'
      }
    }
  );

  return response.data;
}

// Backward-compatible alias: createMndaSubmission now points at the generic path.
const createMndaSubmission = (opts) => createSubmission({ documentType: 'MNDA', ...opts });

module.exports = async function docusealHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { email, name, documentType } = req.body ?? {};

  try {
    const result = await createSubmission({ documentType, clientEmail: email, clientName: name });

    // DocuSeal returns an array-ish object of submitter records (indexed 0..n).
    // Surface the client's signing link as a clean signing_url, plus the raw payload.
    const submitters = Array.isArray(result) ? result : Object.values(result).filter(v => v && typeof v === 'object' && v.role);
    const clientSubmitter = (submitters || []).find(s => s.role === 'Client') || (submitters || [])[0];

    return res.json({
      ok: true,
      submission_id: result.submission_id ?? clientSubmitter?.submission_id,
      signing_url: clientSubmitter?.embed_src,
      ...result
    });
  } catch (err) {
    console.error('DocuSeal submission error:', err.message);
    const status = /configured/i.test(err.message) ? 503 : 400;
    return res.status(status).json({ ok: false, error: err.message });
  }
};

module.exports.createMndaSubmission = createMndaSubmission;
module.exports.createSubmission = createSubmission;
