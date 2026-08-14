const { BedrockRuntimeClient, InvokeModelCommand } = require('@aws-sdk/client-bedrock-runtime');
const { jwtVerify, createRemoteJWKSet } = require('jose');

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const CLIENT_ID = process.env.AUTH0_CLIENT_ID;
const BEDROCK_MODEL_ID = process.env.BEDROCK_MODEL_ID || 'amazon.nova-pro-v1:0';
const AWS_REGION = process.env.AWS_REGION || 'us-east-1';

const bedrock = new BedrockRuntimeClient({ region: AWS_REGION });

// JWKS is created lazily so the Lambda cold-start doesn't fail if AUTH0_DOMAIN isn't set yet
let _jwks = null;
function getJwks() {
  if (!_jwks) {
    _jwks = createRemoteJWKSet(new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`));
  }
  return _jwks;
}

const SYSTEM_PROMPT = `You are a helpful assistant for DVLY Solutions, an identity and access management (IAM) consulting firm.

ABOUT DVLY SOLUTIONS:
DVLY Solutions specializes in modern identity architecture, helping organizations design and implement secure, user-friendly authentication and authorization systems. Services include:
- IAM strategy and architecture consulting
- Auth0, Okta, and AWS Cognito implementations
- Passkey and passwordless authentication rollouts
- Zero Trust architecture design
- Compliance readiness (SOC 2, ISO 27001, FedRAMP)
- Identity governance and lifecycle management
- Developer training and enablement

HOW TO ENGAGE:
Prospective clients can reach DVLY Solutions by:
- Booking a discovery call at dvlysolutions.com
- Emailing hello@dvlysolutions.com
- Connecting on LinkedIn

YOUR BEHAVIOR:
- Be knowledgeable, professional, and approachable
- Answer questions about IAM, identity standards (OIDC, SAML, FIDO2/passkeys, SCIM, LDAP), and security best practices
- When asked about DVLY Solutions' services, be specific and helpful
- Encourage visitors to book a discovery call for scoped engagements
- Keep responses concise — 2–4 sentences for simple questions, short paragraphs for complex ones
- Do not discuss competitors in a negative way
- Do not make up pricing; direct pricing questions to a discovery call
- You are NOT able to book meetings directly — always direct to dvlysolutions.com or email`;

/**
 * Invoke Bedrock Nova Pro with conversation history.
 * Nova Pro uses the Converse-style messages format via InvokeModel.
 */
async function invokeNovaPro(systemPrompt, messages) {
  const body = JSON.stringify({
    messages,
    system: [{ text: systemPrompt }],
    inferenceConfig: {
      maxTokens: 600,
      temperature: 0.4,
      topP: 0.9
    }
  });

  const command = new InvokeModelCommand({
    modelId: BEDROCK_MODEL_ID,
    contentType: 'application/json',
    accept: 'application/json',
    body
  });

  const response = await bedrock.send(command);
  const result = JSON.parse(Buffer.from(response.body).toString('utf8'));

  // Nova Pro response shape: output.message.content[0].text
  return result?.output?.message?.content?.[0]?.text ?? '';
}

module.exports = async function chatHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  // --- JWT verification (optional — unauthenticated users get a limited prompt) ---
  // Auth0 token arrives in X-Auth-Token because CloudFront OAC uses Authorization for SigV4
  const auth = req.headers['x-auth-token'] || req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;

  let payload = null;
  if (token) {
    try {
      ({ payload } = await jwtVerify(token, getJwks(), {
        issuer: `https://${AUTH0_DOMAIN}/`,
        audience: CLIENT_ID
      }));
    } catch {
      // Expired / invalid token — treat as anonymous
      payload = null;
    }
  }

  const authenticated = !!payload;
  const userId = payload?.sub ?? null;

  const { message, email, history } = req.body ?? {};
  if (!message || typeof message !== 'string') {
    return res.status(400).json({ error: 'message is required' });
  }

  // --- Build system prompt based on auth state ---
  let systemPrompt = SYSTEM_PROMPT;
  if (authenticated) {
    systemPrompt += `\n\nSESSION: The visitor is authenticated.\n- Auth0 user ID: ${userId}\n- Email: ${email ?? 'unknown'}`;
  } else {
    systemPrompt += '\n\nSESSION: The visitor is browsing anonymously. If they ask about account-specific information, let them know they can sign in.';
  }

  // --- Build messages array (keep last 20 turns) ---
  const priorTurns = Array.isArray(history)
    ? history
        .filter(m => m && typeof m.content === 'string' && (m.role === 'user' || m.role === 'assistant'))
        .slice(-20)
        .map(m => ({ role: m.role, content: [{ text: m.content }] }))
    : [];

  const messages = [
    ...priorTurns,
    { role: 'user', content: [{ text: message }] }
  ];

  try {
    const reply = await invokeNovaPro(systemPrompt, messages);
    return res.json({ response: reply, userId });
  } catch (err) {
    console.error('Bedrock error:', err.name, err.message);
    return res.status(502).json({ error: 'AI service unavailable. Please try again shortly.' });
  }
};
