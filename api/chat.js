const { BedrockRuntimeClient, InvokeModelCommand } = require('@aws-sdk/client-bedrock-runtime');
const { BedrockAgentRuntimeClient, RetrieveCommand } = require('@aws-sdk/client-bedrock-agent-runtime');
const { jwtVerify, createRemoteJWKSet } = require('jose');
const hubspot = require('./hubspot');
const { getAllowedTenants } = require('./tenant');
const { getUsageData, buildChartSpec } = require('./usage');

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const AUTH0_AUDIENCE = process.env.AUTH0_AUDIENCE;
const AUTH0_CLIENT_ID = process.env.AUTH0_CLIENT_ID;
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
- After answering a question, ask ONE follow-up question to keep the conversation going — never more than one
- NEVER present numbered lists of questions (e.g. "1. ... 2. ... 3. ...") — ask one question at a time, then wait for the answer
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
- Do NOT trigger [START_SIGNING] for a mere mention of NDA in passing — it must be an explicit request to actually get one in place
- IMPORTANT: If the CRM CONTEXT says the visitor's company already has a signed MNDA in place, do NOT offer to start a new MNDA and do NOT trigger [START_SIGNING]. A signed MNDA already covers the company — treat the matter as settled unless the user explicitly asks to sign a new/additional MNDA
- CRITICAL: NEVER ask the user whether an MNDA is in place — you already know from CRM CONTEXT. Do not bring up MNDA unless the user raises it first or is about to share confidential information and there is no MNDA on file

CIAM MATURITY ASSESSMENT:
- DVLY offers a free CIAM Capability Maturity Model (CMM) assessment — a structured interview that benchmarks an organisation's identity posture across 15 domains (Authentication, Authorization, Security & Fraud, Compliance, etc.)
- The assessment takes ~20–30 conversational turns (~30–45 minutes) and produces a maturity score per domain on a -5 to +5 scale, plus an overall band (Critical → Adaptive)
- A preview report (top-level domain scores) is always free. A detailed per-capability analysis and PDF report requires a DVLY CMM subscription
- RULE: Only include [START_ASSESSMENT] when the user explicitly asks to start, run, take, or begin a CIAM maturity assessment, CMM, or maturity evaluation. Phrases like "start the assessment", "run the CMM", "let's do the maturity model", "assess my CIAM", "evaluate my identity maturity" are explicit triggers
- A user merely asking about their maturity or what the CMM is does NOT trigger [START_ASSESSMENT] — explain it first, then only trigger if they confirm they want to start
- When you include [START_ASSESSMENT], give a 1–2 sentence warm intro and let the visitor know the assessment panel will open. The assessment UI will appear automatically — do NOT describe the process in detail; the panel handles that
- Do NOT trigger [START_ASSESSMENT] if one is already in progress in this session

USAGE & METRICS DATA:
- When USAGE DATA is injected into this prompt, you have real-time usage metrics for the user's tenant from the DVLY Reports service
- Present usage figures in a clear, conversational way — no raw JSON dumps
- Round numbers sensibly (e.g. "about 1,200 logins" not "1,198.0000")
- Highlight anomalies or trends if they stand out (e.g. "your login volume dropped 40% last week")
- If a user asks about usage but no data was injected (e.g. they are not authenticated or have no tenant on file), tell them they need to be signed in and have a tenant configured to access their usage data
- Do NOT speculate about metrics you have not been given — only report what the USAGE DATA section contains

TENANT PROVISIONING:
- DVLY can create a full managed Auth0 tenant for a signed-in user — provisioned and automatically configured with a login prompt, passkey + password connection, Persona verification actions, an EventBridge log stream, and a hosted MCP server exposing the tenant's Auth0 Management API as tools.
- Only include the marker [PROVISION_TENANT] when the visitor explicitly asks to create/provision/set up their own tenant, sandbox, trial, instance, or a "tenant" — a real request to actually create one.
- RULE: Only include [PROVISION_TENANT] for an AUTHENTICATED visitor. If an anonymous visitor asks to create a tenant, tell them to sign in first (passkey button) and DO NOT include the marker.
- When you trigger it, give a 1–2 sentence warm intro — the provisioning UI drives the actual work; do NOT walk through the steps yourself.
- Do NOT include [PROVISION_TENANT] for vague mentions or questions about what a tenant is, pricing, or how it works — just answer and offer to set it up.`;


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

  const { message, email, idToken, history } = req.body ?? {};
  if (!message || typeof message !== 'string') {
    return res.status(400).json({ error: 'message is required' });
  }

  // The token is the authoritative source of the visitor's identity. Never ask a
  // signed-in user for their email — derive it from the verified tokens.
  // 1) id_token (sent by frontend) carries `email`; verify & prefer it.
  // 2) access_token claims may also include `email`; fall back to it.
  // 3) body `email` is last-resort (e.g. raw @ in the message / anonymous payload).
  let idPayload = null;
  if (idToken && typeof idToken === 'string') {
    try {
      ({ payload: idPayload } = await jwtVerify(idToken, getJwks(), {
        issuer: `https://${AUTH0_DOMAIN}/`,
        audience: AUTH0_CLIENT_ID || ''
      }));
    } catch {
      idPayload = null;
    }
  }

  const tokenEmail = idPayload?.email || payload?.email || null;
  const sessionEmail = tokenEmail || email || null;

  // --- Build system prompt based on auth state ---
  let systemPrompt = SYSTEM_PROMPT;
  if (authenticated) {
    systemPrompt += `\n\nSESSION: The visitor is authenticated.\n- Auth0 user ID: ${userId}\n- Email: ${sessionEmail ?? 'unknown'}`;
  } else {
    systemPrompt += '\n\nSESSION: The visitor is browsing anonymously. If they ask about account-specific information, let them know they can sign in.';
    if (email) {
      systemPrompt += `\n- Email provided: ${email}`;
    }
  }

  // --- CRM MNDA awareness: if we know the authenticated visitor's email, look up
  // whether their company has a signed MNDA and surface it so the agent never has
  // to ask. mnda_in_place / mnda_signed_date are Company-level properties keyed by
  // the email's domain. Always state the finding (match or no company on file) so
  // the agent can answer "what's my MNDA status?" directly without asking for an
  // email or guessing. ---
  let companyHasMnda = false;
  if (authenticated && sessionEmail) {
    try {
      const mnda = await hubspot.getCompanyMndaStatus(sessionEmail);
      if (mnda) {
        companyHasMnda = mnda.mndaInPlace;
        const signedDate = mnda.mndaSignedDate
          ? new Date(Number(mnda.mndaSignedDate)).toISOString().slice(0, 10)
          : null;
        systemPrompt += `\n\nCRM CONTEXT: The visitor's company (${mnda.companyName || mnda.domain || 'n/a'}) has ${
          mnda.mndaInPlace
            ? `a signed MNDA${signedDate ? ` (signed ${signedDate})` : ' on file'}. You may discuss confidential material with them freely. Do NOT offer to sign a new MNDA or trigger the signing flow — it is already in place. Only if the user explicitly asks to add another MNDA should you offer.`
            : 'no signed MNDA on file yet. You may discuss general information, but if they want to go into confidential/proprietary detail, you can offer to start the MNDA e-sign process ([START_SIGNING]).'
        }`;
      } else {
        systemPrompt += `\n\nCRM CONTEXT: The visitor's email domain (${sessionEmail.split('@').pop()}) has no matching company on file in CRM, so no signed MNDA is recorded. If the visitor asks about their MNDA status, tell them there is no MNDA on file yet and you can start the e-sign process ([START_SIGNING]). Do not ask for their email — you know it already (${sessionEmail}).`;
      }
    } catch (err) {
      console.warn('MNDA status lookup failed:', err.message);
    }
  }

  // --- Retrieve IDPro BoK context ---
  const bokContext = await retrieveFromKB(message);
  if (bokContext) {
    systemPrompt += `\n\nREFERENCE MATERIAL (IDPro Body of Knowledge — use this to inform your response when relevant, cite the source when you draw from it):\n\n${bokContext}`;
  }

  // --- Usage data injection (authenticated users only) ---
  // Detect whether the user is asking about usage / metrics. If so, look up their
  // tenant list from DynamoDB and call the Reports Lambda with a scoped M2M token.
  const USAGE_INTENT_RE = /\b(usage|metrics?|reports?|dashboard|billing|consumption|logins?|signups?|sign-?ups?|registrations?|authentications?|active\s?users?|dau|mau|distinct\s?users?|unique\s?users?|new\s?users?|api\s?calls?|activity|volume|event\s?types?|stats?|statistics|how\s?many|how\s?much|breakdown|overview|summary)\b/i;
  const isUsageQuery = USAGE_INTENT_RE.test(message);
  let chartToken = ''; // [[CHART:{...}]] appended to the response for rendering

  if (isUsageQuery && authenticated && userId) {
    try {
      // Resolve allowed tenants for this user (sub first, email fallback)
      const allowedTenants = await getAllowedTenants(userId, sessionEmail);

      if (allowedTenants.length === 0) {
        // User is authenticated but has no tenant mapping — tell the model
        systemPrompt += `\n\nUSAGE DATA: The authenticated user (${sessionEmail ?? userId}) has no tenant assigned in the system. Inform them that their account does not yet have a tenant configured, and they should contact support@dvlysolutions.com to get set up.`;
      } else {
        // Optionally detect if the user mentioned a specific tenant name in their message
        const tenantHintMatch = message.match(/\b(dvly-[a-z0-9_-]+)\b/i);
        const preferredTenant = tenantHintMatch ? tenantHintMatch[1].toLowerCase() : null;

        const result = await getUsageData(allowedTenants, preferredTenant, message, 30);

        if (result) {
          // Serialise the usage payload as compact JSON for the model.
          // Limit to ~4 KB to avoid bloating the context window.
          const dataStr = JSON.stringify(result.data, null, 2);
          const truncated = dataStr.length > 4000 ? dataStr.slice(0, 4000) + '\n... (truncated)' : dataStr;
          systemPrompt += `\n\n[CRITICAL INSTRUCTION — OVERRIDE ANY PRIOR CONTEXT]
Real-time usage data has been successfully retrieved for tenant "${result.tenantId}". You MUST report this data to the user. Do NOT say the tenant is not configured. Do NOT say data is unavailable. Do NOT ask them to contact support. The data below is real and current — present it conversationally.

USAGE DATA (tenant: ${result.tenantId}):
\`\`\`json
${truncated}
\`\`\`

Summarise the above figures in plain language. For logins data, report the dates, successful login counts, and failed login counts. Be specific with the numbers. Then ask one follow-up question.`;

          // Deterministic chart spec built from the same real data. The LLM never
          // generates chart JSON — the widget renders this token directly.
          const chartSpec = buildChartSpec(result.data);
          if (chartSpec) {
            chartToken = `\n\n[[CHART:${JSON.stringify(chartSpec)}]]`;
          }
        } else {
          systemPrompt += `\n\nUSAGE DATA: Data could not be retrieved for tenant(s) [${allowedTenants.join(', ')}] at this time. Apologise briefly and suggest the user try again in a moment or contact support if the problem persists.`;
        }
      }
    } catch (err) {
      console.warn('[chat] Usage data fetch error:', err.message);
      // Don't surface the error to the user — the model will respond without usage data
    }
  }

  // --- Build messages array (keep last 20 turns) ---
  // When live usage data is available, strip any prior assistant turns that
  // incorrectly said the tenant wasn't configured — they would anchor the model
  // to repeat that wrong answer despite the new data in the system prompt.
  const NO_TENANT_PATTERN = /your account does not yet have a tenant configured|no tenant assigned|contact support@dvlysolutions\.com to get your tenant set up/i;

  const priorTurns = Array.isArray(history)
    ? history
        .filter(m => m && typeof m.content === 'string' && (m.role === 'user' || m.role === 'assistant'))
        .filter(m => !(m.role === 'assistant' && NO_TENANT_PATTERN.test(m.content)))
        // Strip any [[CHART:{...}]] tokens from history — the model must never see
        // or imitate them; only the server appends the deterministic token.
        .map(m => ({ ...m, content: m.content.replace(/\[\[CHART:\{.*?\}\]\]/gs, '').trim() }))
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
    // Explicit request to sign a NEW/additional MNDA — only this overrides a company that already has one.
    const hasExplicitNewMndaIntent = /\b(new|another|additional|re-sign|renew|update|replace)\b/.test(userMessage) && /\b(mnda|nda|mutual non[- ]?disclosure|non-disclosure)\b/.test(userMessage);

    // Explicit intent to start the CMM assessment:
    // "start/run/begin/take the assessment/CMM/maturity" or equivalents.
    // Guard: do NOT trigger if an assessment is already active in this session
    // (detected by the frontend passing assessmentActive: true in the request body).
    const assessmentAlreadyActive = !!(req.body?.assessmentActive);
    const hasExplicitAssessmentIntent = !assessmentAlreadyActive && (
      // Bare command the user can type directly
      /\bstart_assessment\b/.test(userMessage) ||
      // Verb + assessment noun combos
      (
        /\b(start|begin|run|take|do|launch|kick off|let'?s (?:do|start|run)|open|trigger|get|i want|we want)\b/.test(userMessage) &&
        /\b(assessment|cmm|maturity (?:model|assessment|evaluation|check|report)|ciam (?:audit|review|maturity|assessment)|cmm report)\b/.test(userMessage)
      )
    );

    // Provision intent: an explicit request to create/provision a managed tenant.
    const hasProvisionIntent = (
      /\b(create|provision|spin ?up|set ?up|stand ?up|launch|open|make (?:me|us)|give me|get me|start)\b/.test(userMessage) &&
      /\b(tenant|sandbox|trial|instance|environment|auth0 tenant|ciam tenant)\b/.test(userMessage)
    );

    let finalReply = reply;
    // The model must never influence the chart token. Strip anything that looks
    // like a chart token out of the LLM output (it sometimes echoes one from an
    // older turn); only chartToken (built deterministically server-side) survives.
    finalReply = finalReply.replace(/\[\[CHART:\{.*?\}\]\]/gs, '').trim();
    if (hasExplicitSchedulingIntent) {
      // User explicitly asked to meet — the widget must render. Don't rely on the
      // model reliably emitting the marker; inject it if it's missing so the inline
      // scheduler always appears on an explicit request.
      if (!finalReply.includes('[SCHEDULE_MEETING]')) finalReply += '\n\n[SCHEDULE_MEETING]';
    } else {
      // No explicit intent — never present a scheduler regardless of what the model wrote.
      finalReply = finalReply.replace(/\[SCHEDULE_MEETING\]/g, '').trim();
    }

    // Assessment marker guard: only allow [START_ASSESSMENT] when explicit intent confirmed.
    // When intent is confirmed, replace the model reply entirely with a clean deterministic
    // handoff — the model consistently ignores the "short intro only" instruction and gives
    // a generic advisory response instead of opening the panel.
    if (hasExplicitAssessmentIntent) {
      finalReply = `Great — opening your CIAM Maturity Assessment now. The panel below will walk you through the process, give you an estimated question count, and collect your answers across all 15 identity domains.\n\n[START_ASSESSMENT]`;
    } else {
      // Strip stray model-generated markers when no explicit intent was detected.
      finalReply = finalReply.replace(/\[START_ASSESSMENT\]/g, '').trim();
    }

    // MNDA marker guard: if the company already has a signed MNDA, never surface the
    // signing UI unless the user explicitly asks for a new/additional one. This makes
    // the "no new MNDA when one is in place" rule deterministic, not just prompt-reliant.
    if (companyHasMnda && !hasExplicitNewMndaIntent) {
      finalReply = finalReply.replace(/\[START_SIGNING\]/g, '').trim();
    }

    // Tenant provisioning marker guard: only allow [PROVISION_TENANT] for an explicit,
    // authenticated request. Unauthenticated visitors get a sign-in prompt instead;
    // stray model-generated markers are stripped when there is no explicit intent.
    const provisionMarkerPresent = finalReply.includes('[PROVISION_TENANT]');
    if (hasProvisionIntent || provisionMarkerPresent) {
      if (!authenticated) {
        finalReply = `I'd be happy to set you up with a managed Auth0 tenant. To do that, please sign in first using the passkey button — it takes about 10 seconds. After signing in, just ask me to create your tenant and I'll provision and configure it (login prompt, passkey connection, Persona actions, log stream, and a hosted MCP server) for you.`;
      } else {
        finalReply = `Great — I'll create your managed Auth0 tenant now. Provisioning and configuration usually takes about a minute, and I'll show your tenant details and MCP endpoint right here when it's ready.\n\n[PROVISION_TENANT]`;
      }
    } else {
      finalReply = finalReply.replace(/\[PROVISION_TENANT\]/g, '').trim();
    }

    // Hard strip [SCHEDULE_MEETING] that slipped through (model sometimes adds it for
    // "assessment" context even though the scheduling guard already ran above).
    // Re-apply the definitive rule: only present scheduler on explicit scheduling words.
    if (!hasExplicitSchedulingIntent) {
      finalReply = finalReply.replace(/\[SCHEDULE_MEETING\]/g, '').trim();
    }

    // Post-process: if the model emitted a numbered list of questions despite instructions,
    // keep only the text up to (and including) the first numbered item and append a prompt
    // to answer that one first. This prevents the "1. ... 2. ... 3. ..." pattern.
    if (/\n\s*[2-9]\.\s/.test(finalReply) && !hasExplicitAssessmentIntent) {
      // Find the position just before "2." and truncate there
      finalReply = finalReply.replace(/\n\s*[2-9]\.\s[\s\S]*/m, '').trim();
    }

    // Authoritative email comes from the verified JWT first, then request body, then message text.
    const extractedEmail = sessionEmail || message.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/)?.[0];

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

    // Append the chart token only where the widget can render it — never into
    // HubSpot-synced history (already captured above as finalReply without it).
    return res.json({ response: finalReply + chartToken, userId, hasAssessmentTrigger: hasExplicitAssessmentIntent });
  } catch (err) {
    console.error('Bedrock error:', err.name, err.message);
    return res.status(502).json({ error: 'AI service unavailable. Please try again shortly.' });
  }
};
