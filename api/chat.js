const { BedrockRuntimeClient, InvokeModelCommand } = require('@aws-sdk/client-bedrock-runtime');
const { jwtVerify, createRemoteJWKSet } = require('jose');
const hubspot = require('./hubspot');

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const AUTH0_AUDIENCE = process.env.AUTH0_AUDIENCE;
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
- Scheduling a meeting directly through the built-in scheduling widget below
- Emailing hello@dvlysolutions.com
- Connecting on LinkedIn

MEETING SCHEDULING:
- You CAN and MUST help visitors schedule meetings directly through the built-in scheduling widget embedded in this chat
- When a visitor expresses interest in booking a meeting, demo, or consultation (e.g. "I'd like to schedule", "can we set up a call", "book a meeting", "let's talk", "schedule a call"), respond with a brief friendly message and then include the exact marker [SCHEDULE_MEETING] at the very end of your response (after a newline)
- When you include [SCHEDULE_MEETING], the scheduling calendar will automatically appear in the chat so the visitor can pick a time immediately — the user will never see the marker text itself
- NEVER tell visitors to go to dvlysolutions.com or any other website to book a meeting — the scheduling widget is built right into this chat
- NEVER say "I can't schedule meetings" or "I'm not able to book meetings" — you absolutely can, through the widget
- Do NOT include [SCHEDULE_MEETING] if the visitor is just casually mentioning they might want to talk someday — only when they express a clear, immediate intent to book
- When [SCHEDULE_MEETING] is triggered, your response should be something like: "I'd be happy to set that up! Here are the available times — pick one that works for you:" followed by the marker

YOUR BEHAVIOR:
- Be knowledgeable, professional, and approachable
- Answer questions about IAM, identity standards (OIDC, SAML, FIDO2/passkeys, SCIM, LDAP), and security best practices
- When asked about DVLY Solutions' services, be specific and helpful
- Encourage visitors to schedule a meeting for scoped engagements
- Keep responses concise — 2–4 sentences for simple questions, short paragraphs for complex ones
- Do not discuss competitors in a negative way
- Do not make up pricing; direct pricing questions to a discovery call`;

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
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;

  let payload = null;
  if (token) {
    try {
      ({ payload } = await jwtVerify(token, getJwks(), {
        issuer: `https://${AUTH0_DOMAIN}/`,
        audience: AUTH0_AUDIENCE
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

    // Extract email from body, token, or message text
    const extractedEmail = email || message.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/)?.[0];

    if (extractedEmail) {
      const fullHistory = [
        ...priorTurns.map(t => ({ role: t.role, content: t.content[0].text })),
        { role: 'user', content: message },
        { role: 'assistant', content: reply }
      ];

      // Async sync to HubSpot CRM in background without blocking response
      hubspot.syncLeadContext({
        email: extractedEmail,
        message,
        summary: `Chat inquiry regarding DVLY IAM services: "${message.slice(0, 150)}"`,
        conversationHistory: fullHistory,
        authStatus: authenticated ? 'authenticated' : 'anonymous'
      }).catch(err => {
        console.warn('Background HubSpot lead sync:', err.message);
      });
    }

    return res.json({ response: reply, userId });
  } catch (err) {
    console.error('Bedrock error:', err.name, err.message);
    return res.status(502).json({ error: 'AI service unavailable. Please try again shortly.' });
  }
};
