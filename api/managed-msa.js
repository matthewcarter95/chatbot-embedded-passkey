'use strict';

const axios = require('axios');
const hubspot = require('./hubspot');
const { createSubmission } = require('./docuseal');
let oci;
try {
  oci = require('/Users/matthewcarter/software/dvly/streaming-reporting/infrastructure/layers/oci-secrets/nodejs/node_modules/dvly-oci-secrets');
} catch (e) {
  try {
    oci = require('dvly-oci-secrets');
  } catch (e2) {
    oci = null;
  }
}
let SSMClient, GetParameterCommand;
try {
  const ssm = require('@aws-sdk/client-ssm');
  SSMClient = ssm.SSMClient;
  GetParameterCommand = ssm.GetParameterCommand;
} catch (e) {
  // Will use env var only
}

let cachedCrmToken = null;
let crmTokenExpiresAt = 0;

async function getCrmToken() {
  if (cachedCrmToken && Date.now() < crmTokenExpiresAt) {
    return cachedCrmToken;
  }

  // Try env var first
  if (process.env.HUBSPOT_CRM_TOKEN) {
    cachedCrmToken = process.env.HUBSPOT_CRM_TOKEN;
    crmTokenExpiresAt = Date.now() + 3600000;
    return cachedCrmToken;
  }

  // Prefer the same HubSpot auth used by the rest of the chatbot (private app
  // token or OAuth refresh token) so the MSA flow does not require a second,
  // parallel credential.
  try {
    const token = await hubspot.getAccessToken();
    if (token) {
      cachedCrmToken = token;
      crmTokenExpiresAt = Date.now() + 300000;
      return cachedCrmToken;
    }
  } catch (e) {
    console.warn('HubSpot chat auth unavailable for MSA, trying OCI vault:', e.message);
  }

  // Try to get from OCI Vault
  const ocid = process.env.HUBSPOT_CRM_TOKEN_OCID || 'ocid1.vaultsecret.oc1.iad.amaaaaaallwnvmiajs2ih2iwt7o7liaymfb7owan77ff322cbyaen24ci2xq';
  try {
    if (SSMClient && GetParameterCommand) {
      const ssm = new SSMClient({ region: process.env.AWS_REGION || 'us-east-1' });
      const resp = await ssm.send(new GetParameterCommand({ Name: process.env.OCI_KEY_SSM_NAME || '/dvly/oci/private-key', WithDecryption: true }));
      const key = Buffer.from(resp.Parameter.Value, 'base64').toString('utf8');
      oci.configure({
        privateKeyPem: key,
        tenancyOcid: process.env.OCI_TENANCY_OCID,
        userOcid: process.env.OCI_USER_OCID,
        fingerprint: process.env.OCI_KEY_FINGERPRINT,
        region: process.env.OCI_REGION || 'us-ashburn-1'
      });
    }
    const token = await oci.getSecretByOcid(ocid);
    cachedCrmToken = token;
    crmTokenExpiresAt = Date.now() + 300000;
    return cachedCrmToken;
  } catch (e) {
    console.error('Failed to get CRM token:', e.message);
    throw new Error('HubSpot CRM token not available');
  }
}

async function findDealsByContact(contactId, token) {
  try {
    const res = await axios.get(
      `https://api.hubapi.com/crm/v3/objects/contacts/${contactId}/associations/deals`,
      { headers: { Authorization: `Bearer ${token}` } }
    );
    const dealIds = (res.data?.results || []).map(r => r.id);
    if (dealIds.length === 0) return [];
    
    const deals = [];
    for (const dealId of dealIds) {
      try {
        const dealRes = await axios.get(
          `https://api.hubapi.com/crm/v3/objects/deals/${dealId}?properties=dealname,dealstage,pipeline,amount,closedate`,
          { headers: { Authorization: `Bearer ${token}` } }
        );
        deals.push(dealRes.data);
      } catch (e) {
        console.warn(`Failed to fetch deal ${dealId}:`, e.message);
      }
    }
    return deals;
  } catch (e) {
    console.error('Failed to find deals:', e.response?.data || e.message);
    return [];
  }
}

async function createDeal({ dealname, dealstage, pipeline, contactId }, token) {
  const payload = {
    properties: {
      dealname,
      dealstage,
      pipeline
    },
    associations: contactId ? [
      {
        to: { id: String(contactId) },
        types: [{ associationCategory: 'HUBSPOT_DEFINED', associationTypeId: 3 }]
      }
    ] : []
  };
  const res = await axios.post(
    'https://api.hubapi.com/crm/v3/objects/deals',
    payload,
    { headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' } }
  );
  return res.data;
}

function isMissingPropertyError(err) {
  const data = err.response?.data;
  const text = typeof data === 'string' ? data : JSON.stringify(data || {});
  return /PROPERTY_DOESNT_EXIST|No property named|does not exist/i.test(text);
}

async function updateDeal(dealId, properties, token) {
  const res = await axios.patch(
    `https://api.hubapi.com/crm/v3/objects/deals/${dealId}`,
    { properties },
    { headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' } }
  );
  return res.data;
}

async function updateMsaDealProperties(dealId, properties, token) {
  try {
    return await updateDeal(dealId, properties, token);
  } catch (err) {
    if (isMissingPropertyError(err)) {
      console.warn('MSA tracking properties are not configured in HubSpot yet; skipping:', Object.keys(properties).join(', '));
      return null;
    }
    throw err;
  }
}

async function createDealNote(dealId, noteHtml, token) {
  const res = await axios.post(
    'https://api.hubapi.com/crm/v3/objects/notes',
    {
      properties: {
        hs_timestamp: new Date().toISOString(),
        hs_note_body: noteHtml
      },
      associations: [
        {
          to: { id: String(dealId) },
          types: [{ associationCategory: 'HUBSPOT_DEFINED', associationTypeId: 214 }]
        }
      ]
    },
    { headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' } }
  );
  return res.data;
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

module.exports = async function managedMsaHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { email, dealId, pipeline, dealStage, name } = req.body ?? {};
  if (!email) {
    return res.status(400).json({ error: 'email required' });
  }

  try {
    const crmToken = await getCrmToken();
    
    // Find or create contact
    let contact = null;
    try {
      const res = await axios.post(
        'https://api.hubapi.com/crm/v3/objects/contacts/search',
        {
          filterGroups: [{ filters: [{ propertyName: 'email', operator: 'EQ', value: email }] }],
          properties: ['email', 'firstname', 'lastname', 'company', 'jobtitle']
        },
        { headers: { Authorization: `Bearer ${crmToken}`, 'Content-Type': 'application/json' } }
      );
      if (res.data?.results?.length) contact = res.data.results[0];
    } catch (e) {
      console.warn('contact search error:', e.response?.data || e.message);
    }
    if (!contact) {
      // Try to create contact
      try {
        const createRes = await axios.post(
          'https://api.hubapi.com/crm/v3/objects/contacts',
          {
            properties: {
              email,
              ...(name ? { firstname: name.split(' ')[0], lastname: name.split(' ').slice(1).join(' ') || '' } : {}),
              hs_lead_status: 'OPEN',
              lifecyclestage: 'lead'
            }
          },
          { headers: { Authorization: `Bearer ${crmToken}`, 'Content-Type': 'application/json' } }
        );
        contact = createRes.data;
      } catch (e) {
        console.error('Failed to create contact:', e.response?.data || e.message);
        return res.status(404).json({ error: 'contact_not_found' });
      }
    }

    const contactProps = contact.properties || {};
    const first = contactProps.firstname || '';
    const last = contactProps.lastname || '';
    const signerPrintedName = [first, last].filter(Boolean).join(' ').trim() || contactProps.fullname || email;
    const companyName = contactProps.company || '';
    const title = contactProps.jobtitle || '';

    // Find existing deals or create new one
    let deal;
    if (dealId) {
      try {
        const dealRes = await axios.get(
          `https://api.hubapi.com/crm/v3/objects/deals/${dealId}?properties=dealname,dealstage,pipeline`,
          { headers: { Authorization: `Bearer ${crmToken}` } }
        );
        deal = dealRes.data;
        // Ensure it's in the MSA-sent stage
        const targetStage = dealStage || process.env.HUBSPOT_MSA_SENT_STAGE || process.env.HUBSPOT_DEAL_STAGE;
        if (targetStage && deal.properties?.dealstage !== targetStage) {
          await updateDeal(dealId, { dealstage: targetStage }, crmToken);
          deal.properties = { ...(deal.properties || {}), dealstage: targetStage };
        }
      } catch (e) {
        console.warn('Failed to fetch deal by id:', e.message);
        deal = null;
      }
    }

    if (!deal) {
      const existingDeals = await findDealsByContact(contact.id, crmToken);
      // Prefer an existing open MSA deal. Do not attach the MSA signing flow to
      // an unrelated open deal that happens to belong to the same contact.
      const activeDeal = existingDeals.find(d => {
        const stage = d.properties?.dealstage;
        const dealName = d.properties?.dealname || '';
        return (
          stage &&
          !['closedwon', 'closedlost'].includes(stage) &&
          /managed\s*(ciam\s*)?(service|services)?\s*agreement|\bmsa\b/i.test(dealName)
        );
      });
      if (activeDeal) {
        deal = activeDeal;
        const targetStage = dealStage || process.env.HUBSPOT_MSA_SENT_STAGE || process.env.HUBSPOT_DEAL_STAGE;
        if (targetStage && deal.properties?.dealstage !== targetStage) {
          await updateDeal(activeDeal.id, { dealstage: targetStage }, crmToken);
          deal.properties = { ...(deal.properties || {}), dealstage: targetStage };
        }
      } else {
        // Create new deal
        const pipelineId = pipeline || process.env.HUBSPOT_DEAL_PIPELINE || 'default';
        const stageId = dealStage || process.env.HUBSPOT_MSA_SENT_STAGE || process.env.HUBSPOT_DEAL_STAGE || 'contractsent';
        deal = await createDeal({
          dealname: `${companyName || email.split('@')[1] || email} - Managed CIAM MSA`,
          dealstage: stageId,
          pipeline: pipelineId,
          contactId: contact.id
        }, crmToken);
      }
    }

    // Create DocuSeal submission. The MSA template has two signers: the client
    // and DVLY. Both must be present in the submission or DocuSeal will reject it.
    const effectiveDate = new Date().toISOString().slice(0, 10);
    const providerName = process.env.MSA_PROVIDER_NAME || 'Matthew Carter';
    const providerEmail = process.env.MSA_PROVIDER_EMAIL || 'matt.carter@dvlysolutions.com';
    const submitters = [
      {
        role: 'Client',
        email,
        name: signerPrintedName,
        fields: [
          { name: 'EffectiveDate', value: effectiveDate },
          { name: 'CompnayName', value: companyName },
          { name: 'ClientContactEmail', value: email },
          { name: 'SignerPrintedName', value: signerPrintedName },
          { name: 'ClientSigningPartyTitle', value: title }
        ]
      },
      {
        role: 'Dvly',
        email: providerEmail,
        name: providerName,
        fields: [
          { name: 'NameOfSigner', value: providerName }
        ]
      }
    ];

    const result = await createSubmission({
      documentType: 'MANAGED_CIAM_MSA',
      templateId: process.env.MANAGED_CIAM_MSA_TEMPLATE_ID || process.env.MANAGED_CIAM_MSA_TEMPLATE_VERSION,
      send_email: process.env.MANAGED_CIAM_MSA_SEND_EMAIL === 'true',
      clientEmail: email,
      submitters
    });

    const subs = Array.isArray(result) ? result : Object.values(result).filter(v => v && typeof v === 'object' && v.role);
    const client = subs.find(s => s.role === 'Client') || subs[0];
    const submissionId = result.submission_id ?? client?.submission_id ?? null;
    const signingUrl = client?.embed_src || client?.sign_url || client?.url || null;

    // Record the MSA state on the deal so sales can see where signature stands.
    // These custom properties are optional: if they have not been created in the
    // portal yet, the PATCH is skipped rather than failing the whole flow.
    const sentDate = new Date().toISOString().slice(0, 10);
    const msaProperties = {
      msa_status: 'sent',
      msa_sent_date: new Date(`${sentDate}T00:00:00Z`).getTime(),
      msa_signer_email: email,
      ...(submissionId ? { msa_docuseal_submission_id: String(submissionId) } : {}),
      ...(signingUrl ? { msa_signing_url: signingUrl } : {})
    };
    try {
      await updateMsaDealProperties(deal.id, msaProperties, crmToken);
    } catch (e) {
      console.warn('Failed to update MSA deal properties:', e.response?.data || e.message);
    }

    const noteHtml = [
      '<h3>📝 Managed CIAM MSA sent for signature</h3>',
      '<ul>',
      `<li><b>Signer:</b> ${escapeHtml(signerPrintedName)}</li>`,
      `<li><b>Email:</b> ${escapeHtml(email)}</li>`,
      ...(companyName ? [`<li><b>Company:</b> ${escapeHtml(companyName)}</li>`] : []),
      ...(submissionId ? [`<li><b>DocuSeal submission:</b> ${escapeHtml(String(submissionId))}</li>`] : []),
      `<li><b>Status:</b> Sent ${escapeHtml(sentDate)}</li>`,
      '</ul>'
    ].join('');
    try {
      await createDealNote(deal.id, noteHtml, crmToken);
    } catch (e) {
      console.warn('Failed to add MSA note to deal:', e.response?.data || e.message);
    }

    return res.json({
      ok: true,
      dealId: deal.id,
      contactId: contact.id,
      submission_id: submissionId,
      signing_url: signingUrl,
      submitters: subs
    });
  } catch (err) {
    console.error('managed-msa init error:', err.response?.data || err.message);
    return res.status(500).json({ ok: false, error: err.message });
  }
};
