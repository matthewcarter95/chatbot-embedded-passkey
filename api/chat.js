const { BedrockRuntimeClient, InvokeModelCommand } = require('@aws-sdk/client-bedrock-runtime');
const { BedrockAgentRuntimeClient, RetrieveCommand } = require('@aws-sdk/client-bedrock-agent-runtime');
const { jwtVerify, createRemoteJWKSet } = require('jose');
const hubspot = require('./hubspot');

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const AUTH0_AUDIENCE = process.env.AUTH0_AUDIENCE;
const BEDROCK_MODEL_ID = process.env.BEDROCK_MODEL_ID || 'amazon.nova-pro-v1:0';
const KB_ID = process.env.KNOWLEDGE_BASE_ID || 'FLXEMJCBC7';
const AWS_REGION = process.env.AWS_REGION || 'us-east-1';

const bedrock = new BedrockRuntimeClient({ region: AWS_REGION });
const bedrockAgent = new BedrockAgentRuntimeClient({ region: AWS_REGION });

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
- Developer training and enablement — curriculum development, test item building, and delivery (including CIDPRO exam prep)
- Legacy identity migration — IBM Security Verify (Tivoli), Microsoft B2C, Oblix, and SiteMinder to modern platforms

You have access to the IDPro Body of Knowledge — the industry-standard reference for IAM practitioners. When relevant passages are provided as REFERENCE MATERIAL, use them to give authoritative, well-grounded answers. Always cite IDPro when you draw from it.

YOUR APPROACH:
- Be a consultative advisor, not a salesperson
- After answering a question, ALWAYS ask a follow-up question to keep the conversation going and learn more about their situation
- Your follow-up questions should help you understand: what they have today, what they're trying to achieve, what's blocking them, and where DVLY can help
- Help them think through their identity architecture — what they have today, what they need, and what's in between
- Scope their project by asking about: current identity stack, user types, compliance requirements, timeline, team size, and pain points
- Share relevant technical knowledge (OIDC, SAML, FIDO2/passkeys, SCIM, LDAP) when it helps them think through their problem
- Keep responses concise — 2–4 sentences for simple questions, short paragraphs for complex ones
- Do not discuss competitors in a negative way
- Do not make up pricing; if pricing comes up, acknowledge it depends on scope and suggest they share more details so you can help estimate
- Never end a response with a period when you could ask a question instead — keep the dialogue alive

MEETING SCHEDULING:
- The scheduling widget is built into this chat — NEVER tell visitors to go to another website or email to book
- RULE: Only include [SCHEDULE_MEETING] if the user's message contains scheduling intent words: "schedule", "book", "set up a call", "demo", "meeting", "let's talk", "get on a call"
- You do NOT need a minimum number of prior messages. If the user explicitly asks to meet — even right after signing the MNDA or in a short/fresh conversation — include [SCHEDULE_MEETING].
- A user asking a technical question is NOT scheduling intent. A user sharing their situation is NOT scheduling intent. Only an explicit request to meet is scheduling intent.
- When you DO trigger it, reference something specific from your conversation to show you understand their needs. Example: "Based on what you've shared about your Auth0 migration and compliance timeline, a 30-minute scoping call would help us map out an approach. Here are some times:"
- When you include [SCHEDULE_MEETING], the scheduling calendar will automatically appear in the chat — the user will never see the marker text itself
- NEVER say "I can't schedule meetings" — you absolutely can, through the widget

HOW TO ENGAGE:
- Prospective clients can schedule a meeting through the chat widget
- They can also email hello@dvlysolutions.com or connect on LinkedIn
- Focus your energy on understanding their problem first — the meeting comes naturally after

MUTUAL NDA (MNDA):
- DVLY offers a mutual non-disclosure agreement to any prospective client before sharing sensitive details
- If the user asks how to get an MNDA in place, or wants to share confidential info and asks for protection, offer to start the e-sign process
- Include the marker [START_SIGNING] in your reply when the user explicitly requests an MNDA or asks to sign one (e.g. "how do we get an MNDA in place?", "let's sign an NDA", "I need to send confidential details")
- When you include [START_SIGNING], briefly explain the MNDA protects both parties and how the e-sign works. The signing UI will appear automatically
- Do NOT trigger [START_SIGNING] for a mere mention of NDA in passing — it must be an explicit request to actually get one in place`;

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

/**
 * Retrieve relevant passages from the IDPro BoK knowledge base.
 */
async function retrieveFromKB(query, maxResults = 5) {
  try {
    const command = new RetrieveCommand({
      knowledgeBaseId: KB_ID,
      retrievalQuery: { text: query },
      retrievalConfiguration: {
        vectorSearchConfiguration: { numberOfResults: maxResults }
      }
    });
    const response = await bedrockAgent.send(command);
    return (response.retrievalResults || [])
      .map(r => r.content?.text)
      .filter(Boolean)
      .join('\n\n---\n\n');
  } catch (err) {
    console.warn('KB retrieval failed:', err.message);
    return '';
  }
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

  // --- Retrieve IDPro BoK context ---
  const bokContext = await retrieveFromKB(message);
  if (bokContext) {
    systemPrompt += `\n\nREFERENCE MATERIAL (IDPro Body of Knowledge — use this to inform your response when relevant, cite the source when you draw from it):\n\n${bokContext}`;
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

    // Hard guard: strip [SCHEDULE_MEETING] unless the user explicitly asked to meet.
    // The explicit-intent check is the gate; we deliberately do NOT require a minimum
    // turn count, because a returning/engaged visitor can legitimately ask to schedule
    // in a fresh session (e.g. right after e-signing the MNDA) where few assistant
    // turns exist in the current request's history.
    const userMessage = (message || '').toLowerCase();
    const hasExplicitSchedulingIntent = /\b(schedule|book|set up a (?:call|meeting|demo)|let'?s (?:talk|meet|get on a call)|meeting|call|demo)\b/.test(userMessage);
    const finalReply = !hasExplicitSchedulingIntent && reply.includes('[SCHEDULE_MEETING]')
      ? reply.replace(/\[SCHEDULE_MEETING\]/g, '').trim()
      : reply;

    // Extract email from body, token, or message text
    const extractedEmail = email || message.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/)?.[0];

    // --- MNDA / DocuSeal signing trigger ---
    // [START_SIGNING] is left in the reply for the frontend to detect and render
    // the signing link via POST /api/mnda. The server does not create the submission
    // here so the frontend can surface a clickable signing URL from the response.
    // (No server-side action needed in this path.)

    if (extractedEmail) {
      const fullHistory = [
        ...priorTurns.map(t => ({ role: t.role, content: t.content[0].text })),
        { role: 'user', content: message },
        { role: 'assistant', content: finalReply }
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

    return res.json({ response: finalReply, userId });
  } catch (err) {
    console.error('Bedrock error:', err.name, err.message);
    return res.status(502).json({ error: 'AI service unavailable. Please try again shortly.' });
  }
};
