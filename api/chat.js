const { BedrockRuntimeClient, InvokeModelCommand } = require('@aws-sdk/client-bedrock-runtime');
const { BedrockAgentRuntimeClient, RetrieveCommand } = require('@aws-sdk/client-bedrock-agent-runtime');
const { jwtVerify, createRemoteJWKSet } = require('jose');
const hubspot = require('./hubspot');
const { getAllowedTenants, getTenantInventory } = require('./tenant');
const { getUsageData, buildChartSpec } = require('./usage');
const mcp = require('./mcp');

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
- RULE: Only include [SCHEDULE_MEETING] if the user explicitly asks to meet — e.g. "schedule", "book a call/meeting/demo", "set up a call", "let's talk", or "get on a call". A bare mention of "call", "meeting", or "demo" in another context (e.g. a tenant or feature named "demo") is NOT scheduling intent.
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
- Include the marker [START_MSA] in your reply when the user explicitly requests to start a Managed CIAM Service Agreement / MSA (e.g. "I want to start a CIAM Managed service agreement", "let's sign the MSA", "send me the managed service agreement"). When you include [START_MSA], briefly explain it's the agreement for managed CIAM services and the signing UI will appear automatically. Do NOT trigger [START_MSA] for general questions about managed services or pricing.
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
- DVLY can create a full managed Auth0 tenant for a signed-in user — provisioned and automatically configured with a login prompt, passkey + password connection, an EventBridge log stream, and a hosted MCP server exposing the tenant's Auth0 Management API as tools, pre-registered for Claude, VS Code Copilot, GitHub Copilot CLI, and Zed.
- Tenant creation uses a deterministic guided flow. If the user asks to create/provision/set up a tenant, the backend asks one question per turn for: friendly name, region (default us), environment type (dev/test/prod; default dev), custom Auth0 hostname, and final confirmation.
- If the user is not signed in, tell them to sign in with the passkey button first and do not emit [PROVISION_TENANT].
- Never invent tenant names, regions, types, or hostnames. Never emit [PROVISION_TENANT] yourself — the guided flow owns that marker.
- Do NOT treat a tenant-creation request as a tenant-list request, even if a tenant with a similar name already exists.
- Do NOT include [PROVISION_TENANT] for vague mentions or questions about what a tenant is, pricing, or how it works — just answer and offer to set it up.

POST-PROVISIONING AGENT GUIDANCE:
- Once a tenant is provisioned and its MCP endpoint is live, it comes pre-registered for the following AI agent clients: Claude (Claude.ai / Claude Code), VS Code (GitHub Copilot extension), GitHub Copilot CLI, and Zed editor.
- After provisioning completes, give the user the connection instructions for the agent they selected during the provisioning prompts. If the agent was "unknown" or they said they'd decide later, ask which one they'd like to connect first.
- Claude (claude.ai / Claude Code): Tell the user to open Claude settings → Integrations → Add MCP server, enter their MCP endpoint URL, and authenticate when prompted. The endpoint uses OAuth — no API keys or manual secrets needed.
- VS Code GitHub Copilot: Tell the user to open VS Code settings, search for "MCP", add a server entry pointing to their MCP endpoint URL. Auth is handled via the browser OAuth flow on first use.
- GitHub Copilot CLI: Tell the user to run "gh copilot mcp add <their MCP endpoint URL>" and follow the OAuth browser prompt.
- Zed editor: Tell the user to open Zed settings (zed://settings), add a "context_servers" entry with their MCP endpoint URL. OAuth is handled on first connect.
- IMPORTANT: Never tell the user to do anything through the Auth0 management console or dashboard. All tenant configuration is done exclusively through the MCP tools in this chat or as a managed service. If they want to change something in their tenant, they can ask here.

TENANT CONFIGURATION:
- For a signed-in user who owns a managed tenant, you can apply REAL Auth0 configuration changes — create/update applications (including machine-to-machine), connections, resource servers/APIs, actions, rules, log streams, branding, prompts, and more — through the tenant's hosted MCP tools.
- Never claim a change was made unless it actually was. Never invent client IDs, secrets, URLs, or results. The system routes configuration requests to the tools and reports back the real outcome.
- Never tell the user to go to the Auth0 console, Auth0 dashboard, or Auth0 management UI for anything. All changes are made through the MCP tools right here in chat.
- The user's Auth0 user id (the "sub", e.g. "auth0|...") is NOT a tenant id and must never be presented as one. Tenants are identified by the tenant_id values given in MANAGED AUTH0 TENANTS, and are referred to by their human-readable name.
- When the user names a tenant (e.g. "strategic-randomname-for-test"), act on that named tenant — the system translates the name to the correct tenant_id for any operation that needs it. Never ask the user for the tenant_id.
- If a required detail is missing before a change can be made (e.g. an application name or type), ask ONE focused clarifying question first, then apply the change once they answer.
- If the visitor is not signed in or has no managed tenant yet, explain that they need a tenant first and offer to create one (see TENANT PROVISIONING).`;


/**
 * Invoke Bedrock Nova Pro with conversation history.
 * Nova Pro uses the Converse-style messages format via InvokeModel.
 */
async function invokeNovaPro(systemPrompt, messages, options = {}) {
  const body = JSON.stringify({
    messages,
    system: [{ text: systemPrompt }],
    inferenceConfig: {
      maxTokens: options.maxTokens ?? 600,
      temperature: options.temperature ?? 0.4,
      topP: options.topP ?? 0.9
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

// --- Tenant configuration via MCP tools --------------------------------------
// A request is treated as a tenant-config change when it pairs a mutation verb
// with an Auth0 resource noun. Pure provisioning ("create a tenant") is handled
// separately by the [PROVISION_TENANT] flow, so it is deliberately not matched
// here (no resource noun).
const TCONFIG_MUTATION_RE = /\b(add|create|make|register|set ?up|configure|update|change|modify|edit|enable|disable|delete|remove|rotate|regenerate|reset|generate|turn (?:on|off)|assign|grant|rename|attach|detach)\b/i;
const TCONFIG_RESOURCE_RE = /\b(client|application|app|m2m|machine[- ]to[- ]machine|spa|native|connection|social|database|action|trigger|resource server|api|scope|grant|audience|rule|hook|log ?stream|logs?|branding|prompt|universal login|email template|organization|role|permission|password|passkey|secret|client[_ ]?id|credential)s?\b/i;

function isTenantConfigIntent(message) {
  return TCONFIG_MUTATION_RE.test(message) && TCONFIG_RESOURCE_RE.test(message);
}

// Read/list requests against the user's OWN tenant (e.g. "list applications",
// "show me the actions", "what applications do I have"). Routed to the tenant MCP
// read tools instead of the advisory LLM so the data returned is real.
// Only treated as a tenant read when it is scoped to the tenant: an imperative
// read verb, a possessive, or an explicit tenant name — so general knowledge
// questions like "what is passkey authentication?" are NOT captured.
const TCONFIG_IMPERATIVE_READ_RE = /\b(list|show|get|fetch|display|view|see|find|retrieve|describe|enumerate)\b/i;
const TCONFIG_POSSESSIVE_RE = /\b(my|i have|do i have|i own|mine)\b/i;
function isTenantReadIntent(message, tenantNames) {
  if (!TCONFIG_RESOURCE_RE.test(message)) return false;
  if (TCONFIG_IMPERATIVE_READ_RE.test(message)) return true;
  if (TCONFIG_POSSESSIVE_RE.test(message)) return true;
  const lower = message.toLowerCase();
  return (tenantNames || []).some((n) => n && lower.includes(String(n).toLowerCase()));
}

// A pure list request (not a specific-item "get") can be served by a deterministic
// list tool, bypassing the LLM planner entirely.
const TCONFIG_LIST_VERB_RE = /\b(list|show|display|view|see|all|what|which|enumerate|how many)\b/i;
const READ_LIST_TOOL_MAP = [
  { re: /\b(applications?|apps?|clients?)\b/i, tool: 'auth0_list_applications' },
  { re: /\b(actions?)\b/i, tool: 'auth0_list_actions' },
  { re: /\b(resource servers?|apis?|audiences?)\b/i, tool: 'auth0_list_resource_servers' },
  { re: /\b(forms?)\b/i, tool: 'auth0_list_forms' },
  { re: /\blogs?\b/i, tool: 'auth0_list_logs' },
];
function pickReadTool(message) {
  for (const { re, tool } of READ_LIST_TOOL_MAP) {
    if (re.test(message)) return tool;
  }
  return null;
}

const TENANT_LIST_NOUN_RE = /\b(tenants?|tenant ids?|tenant names?|managed tenants?)\b/i;
const TENANT_LIST_VERB_RE = /\b(list|lis|lst|show|what|which|tell me|display|see|view|how many|enumerate|my)\b/i;
const TENANT_ACTION_VERB_RE = /\b(create|provision|spin ?up|set ?up|stand ?up|launch|open|make|deactivate|delete|remove|update|change|configure|enable|disable)\b/i;
function isTenantListIntent(message) {
  const m = (message || '').toLowerCase().trim();
  if (!TENANT_LIST_NOUN_RE.test(m)) return false;
  if (TENANT_ACTION_VERB_RE.test(m)) return false;
  if (TENANT_LIST_VERB_RE.test(m)) return true;
  return m.split(/\s+/).length <= 4;
}
const CUSTOM_DOMAIN_INTENT_RE = /\b(custom domain|auth domain|app domain|domain for (?:my )?apps?|cname|dns|rp ?id|relying party(?: identifier)?|verify (?:my )?domain)\b/i;
function isCustomDomainIntent(message) {
  return CUSTOM_DOMAIN_INTENT_RE.test(message || '');
}
const TENANT_CREATE_VERB_RE = /\b(create|provision|spin ?up|set ?up|stand ?up|launch|start|make me|give me|get me)\b/i;
const TENANT_CREATE_NOUN_RE = /\b(tenants?|auth0 tenants?|ciam tenants?|sandbox|trial|instance|environment)s?\b/i;
function isCreateTenantIntent(message) {
  const m = String(message || '');
  return TENANT_CREATE_VERB_RE.test(m) && TENANT_CREATE_NOUN_RE.test(m);
}
function slugifyTenantName(input) {
  return String(input || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+/, '')
    .slice(0, 63)
    .replace(/-+$/, '') || null;
}
function extractRequestedTenantName(text) {
  const raw = String(text || '');
  const quoted = raw.match(/['"]([a-z0-9][a-z0-9 _-]{1,61})['"]/i);
  if (quoted) return slugifyTenantName(quoted[1]);
  const named = raw.match(/\b(?:name(?:d)?(?:\s+it)?|called|tenant(?:'s)? name(?: is)?)\s+(?:to\s+)?([a-z0-9][a-z0-9 _-]{1,61})/i);
  if (named) return slugifyTenantName(named[1]);
  const slug = raw.match(/\b([a-z][a-z0-9]*(?:[-_][a-z0-9]+)+)\b/i);
  return slug ? slugifyTenantName(slug[1]) : null;
}
const PROVISION_REGION_MAP = {
  us: 'us', usa: 'us', 'united states': 'us', eu: 'eu', europe: 'eu', au: 'au',
  australia: 'au', jp: 'jp', japan: 'jp', ca: 'ca', canada: 'ca', uk: 'uk',
  'united kingdom': 'uk', britain: 'uk',
};
function extractProvisionRegion(text) {
  const match = String(text || '').toLowerCase().match(/\b(us|usa|united states|eu|europe|au|australia|jp|japan|ca|canada|uk|united kingdom|britain)\b/);
  return match ? PROVISION_REGION_MAP[match[1]] : null;
}
const PROVISION_TYPE_MAP = {
  dev: 'dev', development: 'dev', test: 'test', testing: 'test', staging: 'test',
  qa: 'test', prod: 'prod', production: 'prod',
};
function extractProvisionType(text) {
  const match = String(text || '').toLowerCase().match(/\b(dev|development|test|testing|staging|qa|prod|production)\b/);
  return match ? PROVISION_TYPE_MAP[match[1]] : null;
}
function normalizeProvisionHostname(value) {
  const host = String(value || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/[/?#].*$/, '')
    .replace(/\.$/, '');
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(host) ? host : null;
}
function extractProvisionHostname(text) {
  const raw = String(text || '');
  if (/\b(skip|none|no custom domain|without a custom domain|derive it|default|no custom hostname)\b/i.test(raw)) return '';
  const labelled = raw.match(/\b(?:hostname|custom domain|auth domain|domain)\b\s*(?:is|:|=|to)?\s*([a-z0-9][a-z0-9.-]*\.[a-z]{2,})\b/i);
  if (labelled) return normalizeProvisionHostname(labelled[1]);
  const standalone = raw.trim().match(/^([a-z0-9][a-z0-9.-]*\.[a-z]{2,})$/i);
  return standalone ? normalizeProvisionHostname(standalone[1]) : null;
}
function isProvisionConfirmation(text) {
  return /^(yes|y|confirm|confirmed|go ahead|proceed|create it|do it|looks good|that'?s right)\b/i.test(String(text || '').trim());
}
function isProvisionCancellation(text) {
  return /^(cancel|stop|abort|nevermind|never mind)\b/i.test(String(text || '').trim());
}
const PROVISION_STATE_RE = /\[\[PROVISION_STATE:([A-Za-z0-9_-]+)\]\]/;
function encodeProvisionState(state) {
  return `[[PROVISION_STATE:${Buffer.from(JSON.stringify(state)).toString('base64url')}]]`;
}
function decodeProvisionState(text) {
  const match = String(text || '').match(PROVISION_STATE_RE);
  if (!match) return null;
  try {
    const state = JSON.parse(Buffer.from(match[1], 'base64url').toString('utf8'));
    return state && typeof state === 'object' ? state : null;
  } catch {
    return null;
  }
}
function latestProvisionState(turns) {
  for (let i = (turns || []).length - 1; i >= 0; i--) {
    const turn = turns[i];
    if (turn?.role !== 'assistant') continue;
    const state = decodeProvisionState(turn.content);
    if (state) return state;
  }
  return null;
}
function startProvisionState(text) {
  const name = extractRequestedTenantName(text);
  const region = extractProvisionRegion(text);
  const type = extractProvisionType(text);
  const hostname = extractProvisionHostname(text);
  const state = { step: 'name', name, region, type, hostname };
  if (name) state.step = 'region';
  if (name && region) state.step = 'type';
  if (name && region && type) state.step = 'hostname';
  if (name && region && type && hostname !== null) state.step = 'confirm';
  return state;
}
function hostnameLabel(state) {
  if (!state.hostname) return 'derived from your email domain';
  return state.hostname;
}
function provisionStepPrompt(state) {
  if (state.step === 'name') {
    return 'What friendly name do you want for this tenant? This becomes the Auth0 tenant name/slug, e.g. acme-ciam-dev.';
  }
  if (state.step === 'region') {
    return 'Which region should this tenant run in? Options: us, eu, au, jp, ca, uk. Default: us (reply "us" or "default").';
  }
  if (state.step === 'type') {
    return 'Which environment type? dev, test, or prod (staging maps to test). Default: dev.';
  }
  if (state.step === 'hostname') {
    return 'What hostname should we use for the custom Auth0 domain? Reply with just the hostname, e.g. auth.example.com, or "skip" to derive one later.';
  }
  return `Please confirm: tenant "${state.name}" in ${state.region || 'us'} as ${state.type || 'dev'}, with custom domain ${hostnameLabel(state)}. Reply "yes" to create it, or tell me what to change.`;
}
function provisionStepReply(state) {
  return { response: `${provisionStepPrompt(state)}\n\n${encodeProvisionState(state)}` };
}
function handleProvisionPreflight({ authenticated, message, priorTurns }) {
  const text = String(message || '').trim();
  let state = latestProvisionState(priorTurns);
  const createIntent = isCreateTenantIntent(text);
  if (!state && !createIntent) return null;
  if (isProvisionCancellation(text)) {
    return state ? { response: 'No problem — I have not created anything. Ask me to create a tenant whenever you are ready.' } : null;
  }
  if (!authenticated) {
    return { response: 'I can create that tenant for you — please sign in with the passkey button first, then ask me again.' };
  }
  if (!state || createIntent) {
    state = startProvisionState(text);
    return provisionStepReply(state);
  }
  if (state.step === 'name') {
    const name = extractRequestedTenantName(text);
    if (!name) return provisionStepReply(state);
    return provisionStepReply({ ...state, name, step: 'region' });
  }
  if (state.step === 'region') {
    const region = /\b(default|standard)\b/i.test(text) ? 'us' : extractProvisionRegion(text);
    if (!region) return provisionStepReply(state);
    return provisionStepReply({ ...state, region, step: 'type' });
  }
  if (state.step === 'type') {
    const type = /\b(default|standard)\b/i.test(text) ? 'dev' : extractProvisionType(text);
    if (!type) return provisionStepReply(state);
    return provisionStepReply({ ...state, type, step: 'hostname' });
  }
  if (state.step === 'hostname') {
    const hostname = extractProvisionHostname(text);
    if (hostname === null) return provisionStepReply(state);
    return provisionStepReply({ ...state, hostname, step: 'confirm' });
  }
  const updatedName = extractRequestedTenantName(text);
  const updatedRegion = extractProvisionRegion(text);
  const updatedType = extractProvisionType(text);
  const updatedHostname = extractProvisionHostname(text);
  let changed = false;
  if (updatedName) { state.name = updatedName; changed = true; }
  if (updatedRegion) { state.region = updatedRegion; changed = true; }
  if (updatedType) { state.type = updatedType; changed = true; }
  if (updatedHostname !== null) { state.hostname = updatedHostname; changed = true; }
  if (changed) return provisionStepReply({ ...state, step: 'confirm' });
  if (!isProvisionConfirmation(text)) return provisionStepReply({ ...state, step: 'confirm' });
  return {
    response: `Great — creating tenant "${state.name}" in ${state.region} as ${state.type} with custom domain ${hostnameLabel(state)}.\n\n[PROVISION_TENANT]`,
    provisionOptions: {
      tenant_name: state.name,
      region: state.region,
      type: state.type,
      custom_domain_hostname: state.hostname || null,
      agent: 'unknown',
      enable_idv: false,
    },
  };
}

/** Pull the first JSON object out of an LLM response. */
function extractJsonObject(text) {
  if (!text || typeof text !== 'string') return null;
  const start = text.indexOf('{');
  const end = text.lastIndexOf('}');
  if (start === -1 || end === -1 || end < start) return null;
  try { return JSON.parse(text.slice(start, end + 1)); } catch { return null; }
}

/**
 * Handle a detected tenant-configuration request by planning + invoking a tool
 * on the user's tenant MCP server. Returns the assistant reply string, or null
 * to fall through to the normal chat path (e.g. the planner decides this isn't
 * actually a config change).
 */
async function maybeHandleTenantConfig({ authenticated, userId, sessionEmail, allowedTenants, tenantInventory, message, messages }) {
  if (!authenticated || !userId) {
    return "To change your tenant's configuration, please sign in first using the passkey button — then I can apply the change for you.";
  }
  if (!allowedTenants || allowedTenants.length === 0) {
    return "You're signed in, but you don't have a managed tenant yet. Ask me to create one and I'll provision and configure it — after that I can apply configuration changes.";
  }

  // Pick the tenant. The user refers to tenants by their human-readable name, so
  // resolve a name (or an explicit id) mentioned in the message against the
  // inventory. One tenant → use it; several and no match → ask which one.
  const tenantCatalog = (tenantInventory && tenantInventory.length)
    ? tenantInventory
    : allowedTenants.map((id) => ({ tenant_id: id }));
  const lower = message.toLowerCase();
  let pick = tenantCatalog.find((t) =>
    (t.tenant_name && lower.includes(String(t.tenant_name).toLowerCase())) ||
    (t.tenant_id && lower.includes(String(t.tenant_id).toLowerCase())));
  if (!pick && tenantCatalog.length === 1) pick = tenantCatalog[0];
  if (!pick) {
    const labels = tenantCatalog.map((t) => t.tenant_name || t.tenant_id).join(', ');
    return `You have more than one tenant (${labels}). Which one should I update?`;
  }
  const tenantId = pick.tenant_id;

  const ctx = { sub: userId, email: sessionEmail };

  let tools;
  try {
    tools = await mcp.listTools(tenantId, ctx);
  } catch (err) {
    console.warn('[chat] MCP tools/list failed:', err.message);
    return `I couldn't reach your tenant's configuration service right now (${err.message}). Please try again in a moment.`;
  }
  if (!tools || tools.length === 0) {
    return "Your tenant's configuration service returned no tools, so I can't apply changes right now.";
  }

  const catalog = tools.map((t) => ({
    name: t.name,
    description: (t.description || '').split('\n')[0].trim().slice(0, 180),
    required: Array.isArray(t.inputSchema?.required) ? t.inputSchema.required : [],
  }));

  const plannerPrompt = `You are a configuration planner for a managed Auth0 tenant owned by the current user.
Tenant name: ${pick.tenant_name || '(unnamed)'}
Tenant id: ${tenantId}

You may act ONLY through the MCP tools listed below. Never invent tool names or parameters.
AVAILABLE TOOLS:
${JSON.stringify(catalog, null, 2)}

Given the conversation, decide the single next step. Reply with ONLY a compact JSON object — no prose, no markdown fences:
- {"action":"call","tool":"<tool_name>","arguments":{...}}  when you can build a complete, valid argument object from the conversation
- {"action":"clarify","question":"<one focused question>"}  when a required value is missing or ambiguous
- {"action":"unsupported","message":"<short explanation>"}  when the user clearly wants a configuration change that no available tool supports (e.g. deleting a resource when only create/update tools exist)
- {"action":"none"}  when this is not actually a configuration change

Rules:
- Use each tool's "required" parameters to decide whether you have enough information.
- NEVER invent values the user did not give. If the user asks to create a resource but does not provide a name, use "clarify" to ask for the name.
- For "m2m", "machine-to-machine", or "non-interactive" applications, pass app_type "non_interactive" (Auth0's type for M2M). Only pass app_type when the user implies one.
- If a required parameter is unknown, use "clarify" and ask for exactly ONE thing.
- READ requests: when the user asks to SEE or LIST this tenant's own resources (e.g. "list applications", "show me the actions", "what resource servers do I have"), choose the matching read tool (auth0_list_* or auth0_get_*) and call it. Never answer these from your own knowledge.
- WRITE requests: use "call" with the matching create/update tool. Use "clarify" when required values are missing.
- A general knowledge question that is NOT about this tenant's own resources (e.g. "what is passkey authentication?") is NOT a request — use "none".
- Use "unsupported" only when the user clearly wants an operation no available tool can do (e.g. deleting a resource when only create/update tools exist).
- Do NOT ask for the tenant id or domain — it is already known.
- Never claim or perform an action outside these tools.`;

  // Deterministic read fast-path: a simple "list <resources>" request is served by
  // the matching list tool directly so the data returned is real and can't be
  // hallucinated by the planner.
  let plan = null;
  if (!isTenantConfigIntent(message) && TCONFIG_LIST_VERB_RE.test(message)) {
    const readTool = pickReadTool(message);
    if (readTool && tools.some((t) => t.name === readTool)) {
      plan = { action: 'call', tool: readTool, arguments: {} };
    }
  }

  if (!plan) {
    try {
      const raw = await invokeNovaPro(plannerPrompt, messages, { maxTokens: 800, temperature: 0.1 });
      plan = extractJsonObject(raw);
    } catch (err) {
      console.warn('[chat] MCP planner failed:', err.message);
      return null;
    }
  }

  if (!plan || plan.action === 'none') return null;

  if (plan.action === 'unsupported') {
    const msg = typeof plan.message === 'string' && plan.message.trim()
      ? plan.message.trim()
      : `That configuration change isn't something I can apply yet for "${tenantId}". I can create and update applications, resource servers, actions, and forms.`;
    return msg;
  }

  if (plan.action === 'clarify' && typeof plan.question === 'string' && plan.question.trim()) {
    return plan.question.trim();
  }

  if (plan.action === 'call' && typeof plan.tool === 'string') {
    const tool = tools.find((t) => t.name === plan.tool);
    if (!tool) return null;
    const args = plan.arguments && typeof plan.arguments === 'object' ? plan.arguments : {};
    const isRead = /_(list|get)_/i.test(plan.tool);

    let resultText;
    try {
      const result = await mcp.callTool(tenantId, ctx, plan.tool, args);
      resultText = mcp.toolResultToText(result);
    } catch (err) {
      console.warn('[chat] MCP tools/call failed:', err.message);
      return isRead
        ? `I couldn't read that from "${pick.tenant_name || tenantId}" right now (${err.message}). Please try again in a moment.`
        : `I tried to apply that change to "${pick.tenant_name || tenantId}" but it failed: ${err.message}`;
    }

    const summaryPrompt = isRead
      ? `You are the DVLY Solutions assistant. You just ran a READ tool against the user's own managed Auth0 tenant. Report the REAL result faithfully.
Tenant: ${pick.tenant_name || tenantId} (${tenantId})
Tool: ${plan.tool}
Tool result:
${resultText}

Rules:
- Report ONLY what is present in the tool result. NEVER invent or guess names, client ids, types, or counts.
- If the result lists resources, present them as a concise markdown list, one per line, showing each item's name and its key id. If the list is empty, say there are none.
- If a specific item was requested but not found, say so plainly.
- Use plain text only — do not use backticks, code fences, or JSON.
- Keep it short and factual. Do not ask a sales question.
- NEVER tell the user to go to the Auth0 console, Auth0 dashboard, or any external interface — all configuration is handled through this chat.`
      : `You are the DVLY Solutions assistant. You just applied a change to the user's own managed Auth0 tenant using an MCP tool.
Tenant: ${tenantId}
Tool: ${plan.tool}
Arguments: ${JSON.stringify(args)}
Tool result:
${resultText}

Write a concise, friendly confirmation (2–3 sentences) of what was done. Report concrete values from the tool result (e.g. application name, client id, type). If an application was created and has a client secret, note that it is shown only once — the user should copy it now, as it cannot be retrieved later. If the result reports an error, explain it briefly. Never invent details, IDs, or secrets not present in the tool result. Do not ask a follow-up sales question. NEVER tell the user to go to the Auth0 console, Auth0 dashboard, or any external interface — if they need further changes, they can ask here.`;

    try {
      const summary = await invokeNovaPro(summaryPrompt, [{ role: 'user', content: [{ text: message }] }], { maxTokens: 500, temperature: 0.2 });
      return summary.trim() || (isRead
        ? `Here are the results from "${pick.tenant_name || tenantId}".`
        : `Done — I applied the change to "${tenantId}".`);
    } catch (err) {
      console.warn('[chat] MCP summary failed:', err.message);
      // For reads, fall back to the raw tool output so real data is never lost.
      return isRead ? resultText : `Done — I applied the change to "${tenantId}".`;
    }
  }

  return null;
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

  // Resolve the tenants this user may act on (sub first, email fallback). Used by
  // both the usage-data injection and the tenant-configuration (MCP) path below.
  let allowedTenants = [];
  if (authenticated && userId) {
    try {
      allowedTenants = await getAllowedTenants(userId, sessionEmail);
    } catch (err) {
      console.warn('[chat] Tenant lookup failed:', err.message);
    }
  }

  // Enrich the user's tenant ids into a name/domain/status inventory and inject it
  // so the assistant can answer "what tenants do I have?" and translate a
  // human-readable name into the tenant_id control-plane operations require.
  let tenantInventory = [];
  if (authenticated && allowedTenants.length > 0) {
    try {
      tenantInventory = await getTenantInventory(allowedTenants);
    } catch (err) {
      console.warn('[chat] Tenant inventory failed:', err.message);
    }
    if (tenantInventory.length > 0) {
      systemPrompt += `\n\nMANAGED AUTH0 TENANTS — the signed-in user's tenants (authoritative; use this list for any question about which tenants they have and their names, ids, domains, or status):\n` +
        tenantInventory.map((t) => {
          const parts = [`- name: ${t.tenant_name || '(unknown)'}`, `tenant_id: ${t.tenant_id}`];
          if (t.domain) parts.push(`domain: ${t.domain}`);
          if (t.status) parts.push(`status: ${t.status}`);
          if (t.custom_domain) parts.push(`custom_domain: ${t.custom_domain}`);
          if (t.custom_domain_app_url) parts.push(`app_domain: ${t.custom_domain_app_url}`);
          if (t.custom_domain_rp_id) parts.push(`rp_id: ${t.custom_domain_rp_id}`);
          if (t.custom_domain_cname_name && t.custom_domain_cname_value) parts.push(`cname: ${t.custom_domain_cname_name} -> ${t.custom_domain_cname_value}`);
          if (t.custom_domain_status) parts.push(`custom_domain_status: ${t.custom_domain_status}`);
          return parts.join(' | ');
        }).join('\n') +
        `\n\nRules for this list:\n` +
        `- The user refers to tenants by their human-readable NAME. Translate a named tenant to its tenant_id whenever an operation needs it — never ask the user for the id.\n` +
        `- The user's Auth0 user id (sub) is NOT a tenant id. Never present the sub, nickname, or email as a tenant id or tenant nickname.\n` +
        `- Never invent tenant ids, names, or domains — only use the values above.`;
    }
  }

  const NO_TENANT_PATTERN = /your account does not yet have a tenant configured|no tenant assigned|contact support@dvlysolutions\.com to get your tenant set up/i;
  const priorTurns = Array.isArray(history)
    ? history
        .filter(m => m && typeof m.content === 'string' && (m.role === 'user' || m.role === 'assistant'))
        .filter(m => !(m.role === 'assistant' && NO_TENANT_PATTERN.test(m.content)))
        .map(m => ({ ...m, content: m.content.replace(/\[\[CHART:\{.*?\}\]\]/gs, '').trim() }))
        .slice(-20)
        .map(m => ({ role: m.role, content: m.content }))
    : [];

  const provisionPreflight = handleProvisionPreflight({ authenticated, message, priorTurns });
  if (provisionPreflight) {
    const payload = { response: provisionPreflight.response, userId };
    if (provisionPreflight.provisionOptions) payload.provisionOptions = provisionPreflight.provisionOptions;
    return res.json(payload);
  }

  // Deterministic tenant list: answer straight from the inventory so the reply is
  // always complete and accurate (never truncated or hallucinated by the model).
  // Takes precedence over the broad usage-intent regex (e.g. "how many tenants…").
  const tenantNames = tenantInventory.map((t) => t.tenant_name).filter(Boolean);
  const customDomainRequested = isCustomDomainIntent(message);
  if (authenticated && (isTenantListIntent(message) || customDomainRequested) &&
      !isTenantConfigIntent(message) && !isTenantReadIntent(message, tenantNames)) {
    const rows = tenantInventory.length
      ? tenantInventory
      : allowedTenants.map((id) => ({ tenant_id: id }));
    if (rows.length === 0) {
      return res.json({
        response: "You don't have any managed Auth0 tenants yet. Ask me to create one and I'll provision and configure it for you.",
        userId,
      });
    }
    const MCP_BASE_URL = (process.env.MCP_BASE_URL || 'https://ciam-mcp.dvlysolutions.com').replace(/\/$/, '');
    const intro = customDomainRequested && !isTenantListIntent(message)
      ? (rows.length === 1 ? 'Custom-domain setup for your managed Auth0 tenant:' : `Custom-domain setup for your ${rows.length} managed Auth0 tenants:`)
      : (rows.length === 1 ? 'You have one managed Auth0 tenant:' : `You have ${rows.length} managed Auth0 tenants:`);
    const tenantRows = rows.map((t) => ({
      tenant_name: t.tenant_name || null,
      tenant_id: t.tenant_id,
      domain: t.domain || null,
      status: t.status || null,
      mcp_endpoint: `${MCP_BASE_URL}/mcp/${t.tenant_id}`,
      custom_domain: t.custom_domain || null,
      custom_domain_app_url: t.custom_domain_app_url || (t.custom_domain ? `https://${t.custom_domain}` : null),
      custom_domain_apex: t.custom_domain_apex || null,
      custom_domain_rp_id: t.custom_domain_rp_id || null,
      custom_domain_status: t.custom_domain_status || null,
      custom_domain_verification_status: t.custom_domain_verification_status || null,
      custom_domain_cname_name: t.custom_domain_cname_name || null,
      custom_domain_cname_value: t.custom_domain_cname_value || null,
      custom_domain_error: t.custom_domain_error || null,
    }));
    const dnsNotes = tenantRows.map((t) => {
      const label = t.tenant_name || t.tenant_id;
      if (t.custom_domain_error) return `${label}: custom domain setup is pending — ${t.custom_domain_error}`;
      if (!t.custom_domain) return `${label}: no custom domain has been provisioned yet.`;
      const cname = t.custom_domain_cname_name && t.custom_domain_cname_value
        ? `Create a CNAME record \`${t.custom_domain_cname_name}\` → \`${t.custom_domain_cname_value}\` at the DNS provider for \`${t.custom_domain_apex || t.custom_domain}\`. Keep the proxy/CDN setting off for this record, wait for propagation, then verify the domain in Auth0.`
        : `Auth0 is still preparing the CNAME verification record for \`${t.custom_domain}\`; check again shortly.`;
      return `${label}: use \`${t.custom_domain_app_url}\` as the Auth0 domain in your apps (RP ID \`${t.custom_domain_rp_id || t.custom_domain_apex}\`). ${cname}`;
    });
    return res.json({
      response: [intro, ...dnsNotes].join('\n\n') + `\n\n[[TENANTS:${JSON.stringify(tenantRows)}]]`,
      userId,
      tenants: tenantRows,
    });
  }

  if (isUsageQuery && authenticated && userId) {
    try {
      if (allowedTenants.length === 0) {
        // User is authenticated but has no tenant mapping — tell the model
        systemPrompt += `\n\nUSAGE DATA: The authenticated user (${sessionEmail ?? userId}) has no tenant assigned in the system. Inform them that their account does not yet have a tenant configured, and they should contact support@dvlysolutions.com to get set up.`;
      } else {
        // Optionally detect if the user mentioned a specific tenant name in their message
        const tenantHintMatch = message.match(/\b(dvly-[a-z0-9_-]+)\b/i);
        const preferredTenant = tenantHintMatch ? tenantHintMatch[1].toLowerCase() : null;

        const result = await getUsageData(allowedTenants, preferredTenant, message, 30, { sub: userId, email: sessionEmail });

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

  const messages = [
    ...priorTurns.map(t => ({ role: t.role, content: [{ text: t.content }] })),
    { role: 'user', content: [{ text: message }] }
  ];

  // --- Tenant configuration / read (MCP) routing ---
  // When a signed-in user asks to change OR read their tenant's config, route the
  // request to the tenant's MCP tools instead of the advisory prompt. A null result
  // means "not actually a tenant request" — fall through to normal chat.
  if (authenticated && (isTenantConfigIntent(message) || isTenantReadIntent(message, tenantNames))) {
    try {
      const configReply = await maybeHandleTenantConfig({
        authenticated, userId, sessionEmail, allowedTenants, tenantInventory, message, messages,
      });
      if (configReply) {
        return res.json({ response: configReply, userId });
      }
    } catch (err) {
      console.warn('[chat] Tenant config handling error:', err.message);
    }
  }

  try {
    const reply = await invokeNovaPro(systemPrompt, messages);

    // Hard guard: strip [SCHEDULE_MEETING] unless the user explicitly asked to meet.
    // The explicit-intent check is the gate; we deliberately do NOT require a minimum
    // turn count, because a returning/engaged visitor can legitimately ask to schedule
    // in a fresh session (e.g. right after e-signing the MNDA) where few assistant
    // turns exist in the current request's history.
    const userMessage = (message || '').toLowerCase();
    // Obvious scheduling phrases only — a bare "call"/"meeting"/"demo" must NOT
    // trigger the widget (e.g. a tenant named "...-demo" or "how do I add a
    // custom login page to my app" are not scheduling intent).
    const hasExplicitSchedulingIntent = /\b(schedule|book|set ?up a (?:call|meeting|demo|chat)|arrange a (?:call|meeting|demo|chat)|let'?s (?:talk|meet|get on a call|hop on a call|jump on a call)|get on a call|hop on a call|jump on a call|(?:see|get|request|watch) a demo|book some time|schedule some time|talk to (?:someone|your team|the team|a human|an expert)|speak to (?:someone|your team|the team|a human|an expert))\b/.test(userMessage);
    // Explicit request to sign a NEW/additional MNDA — only this overrides a company that already has one.
    const hasExplicitNewMndaIntent = /\b(new|another|additional|re-sign|renew|update|replace)\b/.test(userMessage) && /\b(mnda|nda|mutual non[- ]?disclosure|non-disclosure)\b/.test(userMessage);

    // Managed CIAM MSA intent. Keep this deterministic: a bare mention of managed
    // services must not open a signing flow, and a general question about the MSA
    // must not either. The model may still emit [START_MSA] for a direct request.
    const mentionsMsa = /\b(msa|managed (?:ciam )?(?:service|services) ?agreement|master (?:service|services) ?agreement|(?:managed|service|ciam|msa) contract|service agreement)\b/i.test(userMessage);
    const msaQuestion = /\b(what|why|explain|tell me|learn|understand|pricing|cost|price|cover|include|difference)\b/i.test(userMessage);
    const hasExplicitMsaIntent = mentionsMsa && /\b(start|begin|sign|send|initiate|execute|prepare|generate|ready to|let'?s (?:do|sign|start)|i(?:'d| would) like (?:to (?:start|sign)|the|a|an)|i (?:want|need) (?:to (?:start|sign)|the|a|an)|get (?:the |a |an )?(?:msa|agreement))\b/i.test(userMessage);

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
    const hasProvisionIntent = isCreateTenantIntent(userMessage);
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

    // MSA marker guard: require an explicit request (or an MSA-specific model
    // marker on a non-question turn) before surfacing the signing UI. Strip the
    // legacy [START_CONTRACT] alias and normalise it to [START_MSA].
    const hasMsaMarker = finalReply.includes('[START_MSA]') || finalReply.includes('[START_CONTRACT]');
    const allowMsa = hasExplicitMsaIntent || (hasMsaMarker && mentionsMsa && !msaQuestion);
    if (allowMsa) {
      finalReply = finalReply.replace(/\[START_CONTRACT\]/g, '[START_MSA]');
      if (!finalReply.includes('[START_MSA]')) finalReply += '\n\n[START_MSA]';
    } else {
      finalReply = finalReply.replace(/\[START_MSA\]/g, '').replace(/\[START_CONTRACT\]/g, '').trim();
    }

    // Tenant provisioning marker guard: only allow [PROVISION_TENANT...] for an explicit,
    // authenticated request. Marker form (all collected before emit):
    // [PROVISION_TENANT:name=<tenant_name>:agent=<name>:idv=<true|false>]
    // Parse choices, rewrite to bare marker for frontend, forward options in response.
    const provisionMarkerMatch = finalReply.match(/\[PROVISION_TENANT(?::name=([^:\]]+))?(?::agent=([^:\]]+))?(?::idv=(true|false))?\]/i);
    const provisionMarkerPresent = !!provisionMarkerMatch;
    if (hasProvisionIntent || provisionMarkerPresent) {
      if (!authenticated) {
        finalReply = `I'd be happy to set you up with a managed Auth0 tenant. To do that, please sign in first using the passkey button — it takes about 10 seconds. After signing in, just ask me to create your tenant and I'll walk you through a few quick questions before we kick it off.`;
      } else {
        const chosenName  = provisionMarkerMatch?.[1] ? decodeURIComponent(provisionMarkerMatch[1].trim()) : null;
        const chosenAgent = provisionMarkerMatch?.[2] ?? 'unknown';
        const enableIdv   = provisionMarkerMatch?.[3] === 'true';
        // If the model emitted PROVISION_TENANT but no name was captured, force the name prompt
        // (prevents random default-name tenants).
        if (provisionMarkerPresent && !chosenName) {
          finalReply = finalReply.replace(/\[PROVISION_TENANT(?::[^\]]*)?\]/gi, '').trim();
          finalReply += (finalReply ? '\n\n' : '') + 'Before I create it, what friendly name do you want for this tenant? (This becomes the Auth0 tenant name/slug, e.g. acme-ciam-dev.)';
        } else {
          finalReply = finalReply.replace(/\[PROVISION_TENANT(?::[^\]]*)?\]/gi, '[PROVISION_TENANT]');
          req._provisionOptions = { tenant_name: chosenName, agent: chosenAgent, enable_idv: enableIdv };
        }
      }
    } else {
      finalReply = finalReply.replace(/\[PROVISION_TENANT(?::[^\]]*)?\]/gi, '').trim();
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
    // [START_SIGNING], [START_MSA], [START_CONTRACT], [START_ASSESSMENT], and
    // [PROVISION_TENANT] are left in the reply for the frontend to detect and
    // render. Only the CRM copy strips them.
    const replyForCrm = finalReply
      .replace(/\[START_SIGNING\]/g, '')
      .replace(/\[START_MSA\]/g, '')
      .replace(/\[START_CONTRACT\]/g, '')
      .replace(/\[START_ASSESSMENT\]/g, '')
      .replace(/\[PROVISION_TENANT\]/g, '')
      .replace(/\[SCHEDULE_MEETING\]/g, '')
      .trim();
    // the signing link via POST /api/mnda. The server does not create the submission
    // here so the frontend can surface a clickable signing URL from the response.
    // (No server-side action needed in this path.)

    if (extractedEmail) {
      const fullHistory = [
        ...priorTurns.map(t => ({ role: t.role, content: t.content[0].text })),
        { role: 'user', content: message },
        { role: 'assistant', content: replyForCrm }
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
    const responsePayload = { response: finalReply + chartToken, userId, hasAssessmentTrigger: hasExplicitAssessmentIntent };
    // Forward provisioning options (agent choice, IDV preference) to the frontend
    // so it can pass them to the provision-tenant API when it fires the [PROVISION_TENANT] action.
    if (req._provisionOptions) {
      responsePayload.provisionOptions = req._provisionOptions;
    }
    return res.json(responsePayload);
  } catch (err) {
    console.error('Bedrock error:', err.name, err.message);
    return res.status(502).json({ error: 'AI service unavailable. Please try again shortly.' });
  }
};
