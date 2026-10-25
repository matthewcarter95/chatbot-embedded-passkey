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
  MNDA: process.env.MNDA_TEMPLATE_VERSION,
  MANAGED_CIAM_MSA: process.env.MANAGED_CIAM_MSA_TEMPLATE_ID || process.env.MANAGED_CIAM_MSA_TEMPLATE_VERSION || 'tpl_managed_ciam_msa'
};

/**
 * Resolve the DocuSeal template_id for a given document type.
 * Falls back to the legacy DOCUSEAL_MNDA_TEMPLATE_ID env var for the MNDA so
 * earlier deployments keep working until the new variable is set.
 */
function templateIdFor(documentType, explicitId) {
  if (explicitId) {
    if (typeof explicitId === 'string' && explicitId.trim() !== '') {
      const s = explicitId.trim();
      if (/^\d+$/.test(s)) return Number(s);
      return s;
    }
    if (typeof explicitId === 'number') return explicitId;
  }
  const id = DOCUMENT_TEMPLATES[documentType];
  if (id && String(id).trim() !== '') {
    const s = String(id).trim();
    if (/^\d+$/.test(s)) return Number(s);
    return s;
  }
  if (documentType === 'MNDA' && process.env.DOCUSEAL_MNDA_TEMPLATE_ID) {
    return Number(process.env.DOCUSEAL_MNDA_TEMPLATE_ID);
  }
  return null;
}

/**
 * Create a signing submission.
 *
 * @param {object} opts
 * @param {'MNDA'|'MANAGED_CIAM_MSA'} [opts.documentType] - Which template to use
 * @param {string} [opts.templateId] - Explicit template ID (overrides env)
 * @param {string} opts.clientEmail - Client submitter email (from Auth0 id_token)
 * @param {string} [opts.clientName] - Client submitter display name
 * @param {Array} [opts.submitters] - Full submitters array (overrides default)
 * @param {boolean} [opts.send_email] - Whether to send emails
 * @returns {Promise<{submission_id: string, url: string}|object>}
 */
async function createSubmission(opts = {}) {
  if (!DOCUSEAL_API_TOKEN) {
    throw new Error('DOCUSEAL_API_TOKEN is not configured on the Lambda');
  }
  const documentType = opts.documentType || 'MNDA';
  const templateId = templateIdFor(documentType, opts.templateId);
  if (templateId === null || templateId === undefined || templateId === '') {
    throw new Error(`No template configured for document type "${documentType}"`);
  }
  const clientEmail = opts.clientEmail;
  if (!clientEmail || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(clientEmail)) {
    throw new Error('A valid client email is required to start a submission');
  }

  let submitters;
  if (Array.isArray(opts.submitters) && opts.submitters.length > 0) {
    submitters = opts.submitters;
  } else {
    submitters = [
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
    if (opts.clientName) submitters[0].name = opts.clientName;
  }

  const payload = {
    template_id: templateId,
    order: opts.order || 'preserved',
    submitters,
    ...(opts.send_email !== undefined ? { send_email: opts.send_email } : {}),
    ...(opts.message ? { message: opts.message } : {}),
    ...(opts.redirect_url ? { redirect_url: opts.redirect_url } : {})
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

  const { email, name, documentType, templateId, submitters, send_email, fields } = req.body ?? {};

  try {
    let submissionOpts = { documentType, templateId, clientEmail: email, clientName: name, send_email };
    if (Array.isArray(submitters)) {
      submissionOpts.submitters = submitters;
    } else if (Array.isArray(fields) && (documentType === 'MANAGED_CIAM_MSA' || templateId === 'tpl_managed_ciam_msa')) {
      submissionOpts.submitters = [
        {
          role: 'Client',
          email,
          ...(name ? { name } : {}),
          fields
        }
      ];
    }
    const result = await createSubmission(submissionOpts);

    // DocuSeal returns an array-ish object of submitter records (indexed 0..n).
    // Surface the client's signing link as a clean signing_url, plus the raw payload.
    const submittersArr = Array.isArray(result) ? result : Object.values(result).filter(v => v && typeof v === 'object' && v.role);
    const clientSubmitter = (submittersArr || []).find(s => s.role === 'Client') || (submittersArr || [])[0];

    return res.json({
      ok: true,
      submission_id: result.submission_id ?? clientSubmitter?.submission_id,
      signing_url: clientSubmitter?.embed_src || clientSubmitter?.sign_url || clientSubmitter?.url,
      submitters: submittersArr,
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
