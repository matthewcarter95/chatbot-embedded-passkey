'use strict';

const { BedrockRuntimeClient, InvokeModelCommand } = require('@aws-sdk/client-bedrock-runtime');
const hubspot = require('./hubspot');

const BEDROCK_MODEL_ID = process.env.BEDROCK_MODEL_ID || 'amazon.nova-pro-v1:0';
const AWS_REGION = process.env.AWS_REGION || 'us-east-1';
const bedrock = new BedrockRuntimeClient({ region: AWS_REGION });

module.exports = async function meetingSummaryHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { email, conversationHistory } = req.body ?? {};

  if (!email) {
    return res.status(400).json({ error: 'Email is required to create a meeting summary.' });
  }

  if (!Array.isArray(conversationHistory) || conversationHistory.length === 0) {
    return res.status(400).json({ error: 'Conversation history is required to generate a summary.' });
  }

  try {
    // Generate a concise meeting-ready summary via Bedrock
    const summaryPrompt = `You are a meeting preparation assistant. Summarize the following chat conversation between a visitor and a DVLY Solutions IAM consulting assistant. Write a concise 2-3 sentence meeting brief that captures: (1) who the visitor is and what they're interested in, (2) any specific IAM topics or challenges discussed, and (3) what they'd likely want to cover in a meeting. Be professional and specific. Do not include any greeting or sign-off — just the summary.`;

    const transcript = conversationHistory
      .map(m => `${m.role === 'user' ? 'Visitor' : 'DVLY Assistant'}: ${m.content}`)
      .join('\n');

    const body = JSON.stringify({
      messages: [{ role: 'user', content: [{ text: `${summaryPrompt}\n\n---\n\n${transcript}` }] }],
      system: [{ text: 'You are a concise meeting preparation assistant.' }],
      inferenceConfig: {
        maxTokens: 200,
        temperature: 0.3,
        topP: 0.9
      }
    });

    const command = new InvokeModelCommand({
      modelId: BEDROCK_MODEL_ID,
      contentType: 'application/json',
      accept: 'application/json',
      body
    });

    const bedrockResponse = await bedrock.send(command);
    const result = JSON.parse(Buffer.from(bedrockResponse.body).toString('utf8'));
    const summary = result?.output?.message?.content?.[0]?.text ?? 'Meeting requested from DVLY Solutions chatbot.';

    // Attach summary as a CRM note on the existing contact (created via Auth0 action)
    const syncResult = await hubspot.syncLeadContext({
      email,
      summary: `📅 Meeting Request — ${summary}`,
      conversationHistory: conversationHistory.map(m => ({
        role: m.role,
        content: m.content
      })),
      authStatus: req.headers.authorization ? 'authenticated' : 'guest'
    });

    return res.json({
      ok: true,
      summary,
      contactId: syncResult.contactId,
      noteId: syncResult.noteId
    });
  } catch (err) {
    console.error('Meeting summary error:', err.message);

    if (err.message.includes('not yet authorized')) {
      return res.status(503).json({
        ok: false,
        error: 'HubSpot is not yet authorized. Please install the HubSpot integration first.',
        installUrl: hubspot.getAuthorizationUrl()
      });
    }

    return res.status(500).json({
      ok: false,
      error: 'Failed to generate meeting summary',
      details: err.message
    });
  }
};
