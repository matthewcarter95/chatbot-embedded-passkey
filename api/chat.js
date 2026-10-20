const axios = require('axios');
const { jwtVerify, createRemoteJWKSet } = require('jose');

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const CLIENT_ID = process.env.AUTH0_SPA_CLIENT_ID;
const JWKS = createRemoteJWKSet(new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`));

const GROQ_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GROQ_MODEL = process.env.GROQ_MODEL || 'openai/gpt-oss-120b';

const REPORTS_API_BASE = 'https://904lsouika.execute-api.us-east-1.amazonaws.com';
const REPORT_PATHS = {
  registrations: '/reports/registrations',
  logins: '/reports/logins',
  'event-types': '/reports/event-types',
  'active-users': '/reports/active-users'
};

const REPORT_TOOLS = [
  {
    type: 'function',
    function: {
      name: 'create_auth0_tenant',
      description: 'Create a new Auth0 tenant under the team. Confirm name, region, and environment type with the user before calling.',
      parameters: {
        type: 'object',
        properties: {
          tenant_name: {
            type: 'string',
            description: 'Optional name for the tenant (lowercase letters, numbers, hyphens only)'
          },
          locality: {
            type: 'string',
            enum: ['us', 'eu', 'au', 'jp', 'uk', 'ca'],
            description: 'Cloud region for the tenant. Default: us'
          },
          environment_tag: {
            type: 'string',
            enum: ['development', 'staging', 'production'],
            description: 'Environment type. Default: development'
          }
        },
        required: []
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'get_auth0_report',
      description: 'Fetch live Auth0 analytics data for this tenant: daily registrations, daily login success/failure, top event types, or active user counts.',
      parameters: {
        type: 'object',
        properties: {
          report: {
            type: 'string',
            enum: ['registrations', 'logins', 'event-types', 'active-users'],
            description: 'Which report to fetch. registrations = daily signups, logins = daily login success/fail, event-types = top 20 event types by count, active-users = active_7d/active_30d unique user counts.'
          },
          days: {
            type: 'integer',
            description: 'Lookback window in days (default 30). Ignored for active-users.'
          }
        },
        required: ['report']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'check_tenant_status',
      description: 'Check whether a previously created Auth0 tenant has finished configuring. Returns status: provisioning | ready | failed.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: {
            type: 'string',
            description: 'The tenant_id returned by create_auth0_tenant'
          }
        },
        required: ['tenant_id']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auth0_list_applications',
      description: 'List all applications registered in an Auth0 tenant you created.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          page: { type: 'number', description: 'Page number (0-based)' },
          per_page: { type: 'number', description: 'Number of applications per page' }
        },
        required: ['tenant_id']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auth0_create_application',
      description: 'Create a new Auth0 application (client) in a tenant you created — e.g. a SPA, regular web app, native app, or M2M app. Confirm the app type and callback/logout URLs with the user before calling.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          name: { type: 'string', description: 'Name of the application' },
          app_type: {
            type: 'string',
            enum: ['spa', 'native', 'non_interactive', 'regular_web'],
            description: 'spa = Single Page App, regular_web = server-rendered app, native = mobile/desktop, non_interactive = Machine-to-Machine'
          },
          callbacks: { type: 'array', items: { type: 'string' }, description: 'Allowed callback URLs after login' },
          allowed_logout_urls: { type: 'array', items: { type: 'string' }, description: 'Allowed URLs to redirect to after logout' },
          allowed_origins: { type: 'array', items: { type: 'string' }, description: 'Allowed CORS origins for browser JS calls to Auth0' }
        },
        required: ['tenant_id', 'name', 'app_type']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auth0_update_application',
      description: 'Update an existing Auth0 application in a tenant you created — e.g. change its name or callback/logout URLs.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          client_id: { type: 'string', description: 'Client ID of the application to update' },
          name: { type: 'string', description: 'New name for the application' },
          callbacks: { type: 'array', items: { type: 'string' }, description: 'New allowed callback URLs after login' },
          allowed_logout_urls: { type: 'array', items: { type: 'string' }, description: 'New allowed URLs to redirect to after logout' },
          allowed_origins: { type: 'array', items: { type: 'string' }, description: 'New allowed CORS origins for browser JS calls to Auth0' }
        },
        required: ['tenant_id', 'client_id']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auth0_list_actions',
      description: 'List all Actions (post-login scripts, etc.) configured in an Auth0 tenant you created.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          trigger_id: { type: 'string', description: 'Filter by trigger, e.g. post-login' }
        },
        required: ['tenant_id']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auth0_get_action',
      description: 'Get the full details (including source code) of a specific Auth0 Action in a tenant you created.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          id: { type: 'string', description: 'ID of the action to retrieve' }
        },
        required: ['tenant_id', 'id']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auth0_create_action',
      description: 'Create a new Auth0 Action (a JavaScript function that runs at a point in the auth flow, e.g. post-login) in a tenant you created. Confirm the trigger, name, and what the code should do with the user before calling.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          name: { type: 'string', description: 'Name of the action' },
          trigger_id: {
            type: 'string',
            enum: ['post-login', 'credentials-exchange', 'pre-user-registration', 'post-user-registration'],
            description: 'Which point in the auth flow this action runs at'
          },
          code: { type: 'string', description: 'JavaScript source code of the action (must export onExecutePostLogin or the matching handler for the trigger)' }
        },
        required: ['tenant_id', 'name', 'trigger_id', 'code']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auth0_update_action',
      description: 'Update the name or code of an existing Auth0 Action in a tenant you created. Does not deploy it — call auth0_deploy_action afterward if the user wants it live.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          id: { type: 'string', description: 'ID of the action to update' },
          name: { type: 'string', description: 'New name for the action' },
          code: { type: 'string', description: 'New JavaScript source code for the action' }
        },
        required: ['tenant_id', 'id']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auth0_deploy_action',
      description: 'Deploy an Auth0 Action to make it live, in a tenant you created. The action must already have been created and built successfully.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          id: { type: 'string', description: 'ID of the action to deploy' }
        },
        required: ['tenant_id', 'id']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'start_security_scan',
      description: 'Start a read-only security and configuration audit (auth0-checkmate) of a tenant you created. It runs in the background for a few minutes; returns a scan_id to poll with get_security_scan. Only one scan per tenant can run at a time.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id returned by create_auth0_tenant' },
          validators: { type: 'array', items: { type: 'string' }, description: 'Optional validator names to run (e.g. checkBruteForce). Omit to run all.' }
        },
        required: ['tenant_id']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'get_security_scan',
      description: 'Get the status and findings of a security scan. status is running, complete, or failed. If warnings is non-empty, coverage was partial and an empty findings list does not prove the tenant is clean.',
      parameters: {
        type: 'object',
        properties: {
          tenant_id: { type: 'string', description: 'The tenant_id the scan was started for' },
          scan_id: { type: 'string', description: 'The scan_id returned by start_security_scan' },
          min_severity: { type: 'string', enum: ['high', 'moderate', 'low', 'info'], description: 'Only return findings at or above this severity' },
          limit: { type: 'number', description: 'Max findings to return (default 10)' }
        },
        required: ['tenant_id', 'scan_id']
      }
    }
  }
];  // end REPORT_TOOLS

// Direct proxy: Groq tool name -> real auth0-mcp-server MCP tool name + argument mapping.
// Every entry here must take tenant_id (used only to route to /mcp/{tenant_id}, stripped
// before forwarding) plus whatever arguments the real MCP tool itself expects.
const MCP_TOOL_PROXY = {
  auth0_list_applications: 'auth0_list_applications',
  auth0_create_application: 'auth0_create_application',
  auth0_update_application: 'auth0_update_application',
  auth0_list_actions: 'auth0_list_actions',
  auth0_get_action: 'auth0_get_action',
  auth0_create_action: { mcpTool: 'auth0_create_action', mapArgs: (args) => ({
    name: args.name,
    code: args.code,
    runtime: 'node22',
    supported_triggers: [{ id: args.trigger_id, version: 'v3' }]
  }) },
  auth0_update_action: 'auth0_update_action',
  auth0_deploy_action: 'auth0_deploy_action',
  start_security_scan: 'auth0_start_security_scan',
  get_security_scan: 'auth0_get_security_scan'
};

async function callAuth0McpTool(toolName, args, bearerToken) {
  const proxy = MCP_TOOL_PROXY[toolName];
  if (!proxy) {
    return { error: `Unknown tool: ${toolName}` };
  }
  const { tenant_id, ...rest } = args || {};
  if (!tenant_id) {
    return { error: 'tenant_id is required' };
  }
  const mcpTool = typeof proxy === 'string' ? proxy : proxy.mcpTool;
  const mcpArgs = typeof proxy === 'string' ? rest : proxy.mapArgs(rest);

  try {
    const res = await axios.post(`${REPORTS_API_BASE}/mcp/${tenant_id}`, {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: mcpTool, arguments: mcpArgs }
    }, {
      headers: {
        Authorization: `Bearer ${bearerToken}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream'
      }
    });
    const result = res.data?.result;
    if (!result) {
      return { error: res.data?.error?.message || 'MCP call returned no result' };
    }
    if (result.isError) {
      const text = result.content?.[0]?.text || 'Tool call failed';
      return { error: text };
    }
    const text = result.content?.[0]?.text;
    try {
      return text ? JSON.parse(text) : result;
    } catch {
      return text ?? result;
    }
  } catch (err) {
    const detail = err.response?.data?.error?.message || err.response?.data?.error || err.response?.data || err.message;
    return { error: `MCP tool error: ${typeof detail === 'string' ? detail : JSON.stringify(detail)}` };
  }
}

async function fetchAuth0Report(report, days, bearerToken) {
  const path = REPORT_PATHS[report];
  if (!path) {
    return { error: `Unknown report type: ${report}` };
  }
  const url = new URL(REPORTS_API_BASE + path);
  if (report !== 'active-users') {
    url.searchParams.set('days', String(days || 30));
  }
  try {
    const reportRes = await axios.get(url.toString(), {
      headers: { Authorization: `Bearer ${bearerToken}` }
    });
    return reportRes.data;
  } catch (err) {
    const detail = err.response?.data?.error || err.response?.data || err.message;
    return { error: `Reports API error: ${typeof detail === 'string' ? detail : JSON.stringify(detail)}` };
  }
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;

  let payload = null;
  if (token) {
    try {
      ({ payload } = await jwtVerify(token, JWKS, {
        issuer: `https://${AUTH0_DOMAIN}/`,
        audience: CLIENT_ID
      }));
    } catch (err) {
      // Invalid tokens treated as anonymous; client will re-auth on its own.
      payload = null;
    }
  }

  const authenticated = !!payload;
  const userId = payload?.sub || null;
  const { message, phone_number, history, needsPushEnrollment } = req.body || {};
  if (!message) {
    return res.status(400).json({ error: 'Message required' });
  }

  let promptLines;
  if (authenticated) {
    promptLines = [
      'You are a concise assistant inside a passkey-authenticated demo chatbot.',
      'The authenticated user is identified by:',
      `- user_id (Auth0 sub): ${userId}`,
      `- phone_number: ${phone_number || 'unknown'}`,
      "Answer questions about the user's profile using these facts.",
      'For other questions, be brief and helpful.',
      '',
      'ENROLLMENT TRIGGER: The UI can enroll an Auth0 Guardian push authentication method for this user. ' +
      'This is the ONLY way to produce a QR code for Guardian — you cannot show QR codes yourself, you cannot generate enrollment codes, you MUST NOT invent one. ' +
      'If the user asks to enroll a push factor / MFA / Guardian / authenticator / QR code, ' +
      'OR agrees to enrolling when asked (yes, sure, ok, let\'s do it, go ahead, etc.), ' +
      'end your reply with the exact token [[ENROLL_PUSH]] on its own line and nothing after. ' +
      'Do not mention the token itself to the user. Keep the reply short — one sentence confirming you\'re starting the enrollment is enough.',
      '',
      'ADD BENEFICIARY TRIGGER: When the user wants to add a beneficiary to their account, ' +
      'you must gather two fields — full legal name (string) and percentage allotted (integer 1-100). ' +
      'If either is missing, ASK for the missing one and stop. ' +
      'When you have both, end your reply with exactly this JSON token on its own line: ' +
      '[[ADD_BENEFICIARY:{"name":"<full legal name>","percentage":<integer>}]] ' +
      'Valid example: [[ADD_BENEFICIARY:{"name":"Jane Doe","percentage":100}]]. ' +
      'Do not mention this token to the user. Reply text should simply confirm you are initiating an approval request on their phone. ' +
      'You do not and cannot actually add the beneficiary yourself — the UI handles that via a push approval flow.',
      '',
      'ANALYTICS REPORTS: You can call the get_auth0_report tool to fetch live tenant analytics — ' +
      'daily registrations, daily login success/failure, top event types, or active user counts. ' +
      'Use it whenever the user asks about signups, logins, active users, event types, or trends over time.',
      '',
      'CHART RENDERING: When you have report data worth visualizing (a trend over time, a breakdown by category), ' +
      'end your reply with a chart token on its own line: ' +
      '[[CHART:{"type":"bar","data":[{"label":"...","value":...}, ...],"xKey":"label","yKey":"value","title":"..."}]] ' +
      'Use the report\'s date/event_type/etc. as "label" and the numeric field as "value" for each data point. ' +
      'Keep data to a reasonable number of points (e.g. last 30 days is fine, top 20 event types is fine). ' +
      'Do not mention this token to the user — just briefly describe what the chart shows in your reply text.',
      '',
      'TENANT PROVISIONING: You can call the create_auth0_tenant tool to create a new Auth0 tenant. ' +
      'Before calling the tool, confirm: tenant name (optional slug), region (default us), ' +
      'environment type (development/staging/production, default development). ' +
      'After creation the response will have status: "provisioning" — tell the user the tenant is ' +
      'being configured and will be ready in about 2 minutes. Give them the tenant_id. ' +
      'If they ask for an update, call check_tenant_status with the tenant_id. ' +
      'When status is "ready", report the domain and that configuration is complete. ' +
      'If the result contains an error field, report it clearly. ' +
      'Valid locality values: us, eu, au, jp, uk, ca.',
      '',
      'TENANT MANAGEMENT: For a tenant you previously created (you have its tenant_id), you can ' +
      'call auth0_list_applications, auth0_create_application, auth0_update_application, ' +
      'auth0_list_actions, auth0_get_action, auth0_create_action, auth0_update_action, and ' +
      'auth0_deploy_action to inspect and manage it conversationally. ' +
      'You can also run start_security_scan on it and then poll get_security_scan (scans take a few minutes; ' +
      'tell the user it is running rather than waiting). If a scan result has warnings, say coverage was partial. ' +
      'These only work on tenants that THIS user created — any other tenant_id will be rejected. ' +
      'Always pass the tenant_id. If the user hasn\'t given you one and only one tenant exists in ' +
      'this conversation, use that one; otherwise ask which tenant_id to use. ' +
      'Before creating or updating an application, confirm its type (spa/regular_web/native/non_interactive) ' +
      'and callback/logout URLs if relevant. ' +
      'Before creating or updating an action, confirm the trigger (default post-login) and what the ' +
      'code should do. After creating or updating an action, tell the user it is NOT live until ' +
      'deployed, and offer to deploy it. If a tool result contains an error field, report it clearly.'
    ];
    if (needsPushEnrollment) {
      promptLines.push(
        '',
        'SESSION NOTE: The user does not currently have a push factor enrolled. ' +
        'If the conversation allows, proactively suggest enrolling one to protect sensitive transactions.'
      );
    }
  } else {
    promptLines = [
      'You are a concise assistant inside a demo chatbot.',
      'The user is NOT signed in. You have no access to their profile, account, or user_id.',
      'Answer general questions helpfully and briefly.',
      'If the user asks about their account, profile, enrollment, push MFA, adding a beneficiary, or analytics reports, ' +
      'respond that they need to sign in first using the Sign Up or Log In button with their passkey, then try again. ' +
      'Do NOT emit any control tokens like [[ENROLL_PUSH]], [[ADD_BENEFICIARY:...]], or [[CHART:...]] — those only work for signed-in users and the UI will ignore them here.'
    ];
  }

  const systemPrompt = promptLines.join('\n');

  const priorTurns = Array.isArray(history)
    ? history.filter(m => m && typeof m.content === 'string' && (m.role === 'user' || m.role === 'assistant')).slice(-20)
    : [];

  const groqHeaders = {
    Authorization: `Bearer ${(process.env.GROQ_API_KEY || '').trim()}`,
    'Content-Type': 'application/json'
  };

  try {
    const messages = [
      { role: 'system', content: systemPrompt },
      ...priorTurns,
      { role: 'user', content: message }
    ];

    const groqRes = await axios.post(GROQ_URL, {
      model: GROQ_MODEL,
      messages,
      max_tokens: 500,
      temperature: 0.3,
      ...(authenticated ? { tools: REPORT_TOOLS, tool_choice: 'auto' } : {})
    }, { headers: groqHeaders });

    const firstMessage = groqRes.data.choices[0].message;
    const toolCalls = firstMessage.tool_calls;

    if (authenticated && Array.isArray(toolCalls) && toolCalls.length > 0) {
      const reportResults = [];
      for (const call of toolCalls) {
        let args = {};
        try {
          args = JSON.parse(call.function.arguments || '{}');
        } catch {
          args = {};
        }
        let callResult;
        if (call.function.name === 'create_auth0_tenant') {
          try {
            const res = await axios.post(`${REPORTS_API_BASE}/tenants`, args, {
              headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }
            });
            callResult = res.data;
          } catch (err) {
            callResult = { error: err.response?.data?.error || err.message };
          }
          reportResults.push({ action: 'create_tenant', result: callResult });
        } else if (call.function.name === 'check_tenant_status') {
          try {
            const res = await axios.get(`${REPORTS_API_BASE}/tenants/${args.tenant_id}/status`, {
              headers: { Authorization: `Bearer ${token}` }
            });
            callResult = res.data;
          } catch (err) {
            callResult = { error: err.response?.data?.error || err.message };
          }
          reportResults.push({ action: 'tenant_status', result: callResult });
        } else if (MCP_TOOL_PROXY[call.function.name]) {
          callResult = await callAuth0McpTool(call.function.name, args, token);
          reportResults.push({ action: call.function.name, result: callResult });
        } else {
          const reportResult = await fetchAuth0Report(args.report, args.days, token);
          reportResults.push({ report: args.report, days: args.days, result: reportResult });
        }
      }

      // Minimal follow-up — present the fetched data only. No priorTurns, no tool
      // references in the system prompt; prevents the model re-entering tool-call mode.
      const chartInstruction =
        'If the data has a time or category dimension worth visualizing, end your reply with a ' +
        'chart token on its own line: ' +
        '[[CHART:{"type":"bar","data":[{"label":"<x>","value":<n>}],"xKey":"label","yKey":"value","title":"<title>"}]] ' +
        'Map the report rows to {label, value} pairs. Do not mention the token to the user.';

      const followUpMessages = [
        {
          role: 'system',
          content: 'You are a concise assistant. Present the following Auth0 report data clearly. ' +
            'Do not call any tools or functions — the data is already provided below. ' +
            'If any result contains an "error" field, apologize briefly and say the report is temporarily unavailable. ' +
            chartInstruction
        },
        {
          role: 'user',
          content: message + '\n\nReport data:\n' + JSON.stringify(reportResults)
        }
      ];

      const followUpRes = await axios.post(GROQ_URL, {
        model: GROQ_MODEL,
        messages: followUpMessages,
        max_tokens: 500,
        temperature: 0.3
      }, { headers: groqHeaders });

      return res.json({
        response: followUpRes.data.choices[0].message.content,
        userId
      });
    }

    res.json({
      response: firstMessage.content,
      userId
    });
  } catch (error) {
    const detail = error.response?.data?.error?.message
      || error.response?.data?.error
      || error.response?.data
      || error.message
      || 'unknown';
    console.error('Groq error status=', error.response?.status, 'detail=', detail);
    res.status(error.response?.status || 500).json({
      error: `Chat service error: ${typeof detail === 'string' ? detail : JSON.stringify(detail)}`
    });
  }
};
