'use strict';

const hubspot = require('./hubspot');

module.exports = async function leadHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { email, name, firstname, lastname, company, phone, message, summary, history, conversationHistory, authStatus } = req.body ?? {};

  if (!email) {
    return res.status(400).json({ error: 'Email address is required to capture lead.' });
  }

  try {
    const result = await hubspot.syncLeadContext({
      email,
      name,
      firstname,
      lastname,
      company,
      phone,
      message,
      summary,
      conversationHistory: conversationHistory || history || [],
      authStatus: authStatus || (req.headers.authorization ? 'authenticated' : 'guest')
    });

    return res.json({
      ok: true,
      message: 'Lead and conversation context successfully synced to HubSpot!',
      contactId: result.contactId,
      noteId: result.noteId,
      isNew: result.isNew
    });
  } catch (err) {
    console.error('Lead sync to HubSpot failed:', err.message);
    // If not authorized yet, return informative message rather than crash
    if (err.message.includes('not yet authorized')) {
      return res.status(503).json({
        ok: false,
        error: err.message,
        installUrl: hubspot.getAuthorizationUrl()
      });
    }

    return res.status(500).json({
      ok: false,
      error: 'Failed to sync lead context to HubSpot',
      details: err.message
    });
  }
};
