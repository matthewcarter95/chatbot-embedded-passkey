'use strict';

const axios = require('axios');
const hubspot = require('./hubspot');
const { createSubmission } = require('./docuseal');
const oci = require('/Users/matthewcarter/software/dvly/streaming-reporting/infrastructure/layers/oci-secrets/nodejs/node_modules/dvly-oci-secrets');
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

async function updateDeal(dealId, properties, token) {
  const res = await axios.patch(
    `https://api.hubapi.com/crm/v3/objects/deals/${dealId}`,
    { properties },
    { headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' } }
  );
  return res.data;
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
    let contact = await hubspot.findContactByEmail(email, crmToken);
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
        // Ensure it's in Pending Sign stage
        if (dealStage && deal.properties?.dealstage !== dealStage) {
          await updateDeal(dealId, { dealstage: dealStage }, crmToken);
        }
      } catch (e) {
        console.warn('Failed to fetch deal by id:', e.message);
        deal = null;
      }
    }

    if (!deal) {
      const existingDeals = await findDealsByContact(contact.id, crmToken);
      // Look for non-closed deals
      const activeDeal = existingDeals.find(d => {
        const stage = d.properties?.dealstage;
        return stage && !['closedwon', 'closedlost'].includes(stage);
      });
      if (activeDeal) {
        deal = activeDeal;
        if (dealStage && deal.properties?.dealstage !== dealStage) {
          await updateDeal(activeDeal.id, { dealstage: dealStage }, crmToken);
        }
      } else {
        // Create new deal
        const pipelineId = pipeline || process.env.HUBSPOT_DEAL_PIPELINE || 'default';
        const stageId = dealStage || process.env.HUBSPOT_DEAL_STAGE || 'contractsent';
        deal = await createDeal({
          dealname: `${companyName || email.split('@')[1] || email} - Managed CIAM MSA`,
          dealstage: stageId,
          pipeline: pipelineId,
          contactId: contact.id
        }, crmToken);
      }
    }

    // Create DocuSeal submission
    const submitters = [
      {
        role: 'Client',
        email,
        fields: [
          { name: 'SignerPrintedName', value: signerPrintedName },
          { name: 'ClientContactEmail', value: email },
          { name: 'SignerName', value: companyName || (email.split('@')[1] || email) },
          { name: 'ClientSigningPartyTitle', value: title },
          { name: 'CompanyName', value: companyName }
        ]
      }
    ];

    const result = await createSubmission({
      documentType: 'MANAGED_CIAM_MSA',
      templateId: process.env.MANAGED_CIAM_MSA_TEMPLATE_ID || 'tpl_managed_ciam_msa',
      send_email: false,
      submitters
    });

    const subs = Array.isArray(result) ? result : Object.values(result).filter(v => v && typeof v === 'object' && v.role);
    const client = subs.find(s => s.role === 'Client') || subs[0];

    return res.json({
      ok: true,
      dealId: deal.id,
      contactId: contact.id,
      submission_id: result.submission_id ?? client?.submission_id,
      signing_url: client?.embed_src || client?.sign_url || client?.url,
      submitters: subs
    });
  } catch (err) {
    console.error('managed-msa init error:', err.response?.data || err.message);
    return res.status(500).json({ ok: false, error: err.message });
  }
};
