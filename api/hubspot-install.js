'use strict';

const hubspot = require('./hubspot');

module.exports = async function hubspotInstallHandler(req, res) {
  const authUrl = hubspot.getAuthorizationUrl();
  
  // Return redirect instructions or HTML redirect
  if (req.headers.accept?.includes('application/json')) {
    return res.json({ url: authUrl });
  }

  // HTML auto-redirect
  res.status(302);
  res.json({ redirect: authUrl });
};
