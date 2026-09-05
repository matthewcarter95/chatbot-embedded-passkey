'use strict';

const hubspot = require('./hubspot');

module.exports = async function hubspotCallbackHandler(req, res) {
  const code = req.query?.code || req.body?.code;

  if (!code) {
    return res.status(400).json({ error: 'Missing authorization code in query string (?code=...)' });
  }

  try {
    const tokenData = await hubspot.exchangeAuthorizationCode(code);
    console.log('✅ HubSpot OAuth tokens successfully generated!');
    console.log('HubSpot Refresh Token:', tokenData.refresh_token);

    return res.status(200).send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>HubSpot Connected — DVLY Solutions</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f4f7fb; color: #1a1a2e; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
          .card { background: #fff; padding: 40px; border-radius: 12px; box-shadow: 0 4px 24px rgba(0,0,0,0.08); max-width: 540px; text-align: center; }
          h1 { color: #0f62fe; margin-bottom: 12px; }
          p { color: #555; line-height: 1.6; }
          .token-box { background: #eef2ff; border: 1px solid #c7d2fe; border-radius: 8px; padding: 12px; margin: 20px 0; word-break: break-all; font-family: monospace; font-size: 12px; text-align: left; }
          .btn { display: inline-block; background: #0f62fe; color: #fff; text-decoration: none; padding: 10px 20px; border-radius: 6px; font-weight: 600; margin-top: 16px; }
        </style>
      </head>
      <body>
        <div class="card">
          <h1>🎉 HubSpot Connected!</h1>
          <p>The DVLY Chatbot has been successfully authorized with your HubSpot account. Leads and conversation context will now automatically sync to your HubSpot CRM.</p>
          <div class="token-box">
            <strong>Refresh Token:</strong><br/>
            ${tokenData.refresh_token}
          </div>
          <a class="btn" href="https://talk.dvlysolutions.com/">Return to Chatbot</a>
        </div>
      </body>
      </html>
    `);
  } catch (err) {
    console.error('HubSpot OAuth token exchange failed:', err.response?.data || err.message);
    return res.status(500).json({
      error: 'HubSpot token exchange failed',
      details: err.response?.data || err.message
    });
  }
};
