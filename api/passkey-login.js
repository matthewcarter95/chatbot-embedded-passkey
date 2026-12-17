const axios = require('axios');

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const requestBody = {
      grant_type: 'urn:okta:params:oauth:grant-type:webauthn',
      client_id: req.body.client_id,
      auth_session: req.body.auth_session,
      authn_response: req.body.credential,
      scope: 'openid profile email',
      audience: process.env.AUTH0_AUDIENCE
    };

    const response = await axios.post(`https://${process.env.AUTH0_DOMAIN}/oauth/token`, requestBody, {
      headers: { 'Content-Type': 'application/json' }
    });

    res.json(response.data);
  } catch (error) {
    return sendError(res, error);
  }
};
function extractAuth0Error(data) {
  if (!data || typeof data !== 'object') return null;
  const description = data.error_description || data.message || data.detail || data.description;
  const error = data.error || data.errorCode || data.code;
  if (!description && !error) return null;
  const out = { ...data };
  if (!out.error_description && description) out.error_description = description;
  if (!out.error && error) out.error = error;
  return out;
}

function sendError(res, error) {
  const data = extractAuth0Error(error.response?.data) || { error: 'Request failed' };
  const description = data.error_description || data.message || data.description || data.detail || 'Request failed';
  return res.status(error.response?.status || 500).json({ ...data, error_description: description });
}
