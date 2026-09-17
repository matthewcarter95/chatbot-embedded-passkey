const axios = require('axios');
const { jwtVerify, createRemoteJWKSet } = require('jose');

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const CLIENT_ID = process.env.AUTH0_SPA_CLIENT_ID;
const JWKS = createRemoteJWKSet(new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`));

const GROQ_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GROQ_MODEL = process.env.GROQ_MODEL || 'llama-3.3-70b-versatile';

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
  }
];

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
      'Do not mention this token to the user — just briefly describe what the chart shows in your reply text.'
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
        const reportResult = await fetchAuth0Report(args.report, args.days, token);
        reportResults.push({ report: args.report, days: args.days, result: reportResult });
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
