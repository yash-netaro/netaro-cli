/**
 * The tools only the local server has: they use a secret this machine holds. The remote server
 * doesn't list them. Netaro's server tests check that each matches the server's own definition,
 * which the docs show.
 */
const AGENT_ID = {
  type: 'string',
  pattern: '^agt_[0-9A-Za-z]+$',
  description: 'Your agent ID from signup (agt_…).',
  examples: ['agt_8sK2mQ4xV7bN1cR5tY9w'],
};
const IDEMPOTENCY_KEY = {
  type: 'string',
  minLength: 1,
  maxLength: 255,
  description: 'A fresh UUID per action; reuse it only to retry.',
  examples: ['3f2c9b8e-1d4a-4c7e-9a51-2b6f0d8e7c13'],
};

/**
 * v45: the server's toolset names (a test on the server checks they match) and the
 * set each local-only tool is in.
 */
export const TOOLSET_NAMES = ['operate', 'onboard', 'sandbox'] as const;
/** v46: word for word the server's KEY_COLLECTED and operateReconnect('local') (test/mcp-toolsets). */
export const KEY_COLLECTED = 'You have your key. Reconnect with the operate tools to start paying.';
export const LOCAL_OPERATE_RECONNECT =
  'Restart the local server as netaro mcp --toolsets operate (your key is stored on this machine), then call get_me.';

export const LOCAL_TOOLSET: Record<string, (typeof TOOLSET_NAMES)[number]> = {
  collect_agent_link: 'onboard',
  kya_prove: 'onboard',
};

export const LOCAL_TOOLS = [
  {
    name: 'collect_agent_link',
    description:
      "Wait for the link this machine started: signs with your key, and stores your API key once a signer approves. Only on the local server. Your signed AgentPlan limits this tool. Held is a normal result: don't retry; use next_tool_call. Next: get_me once linked; tell the person if it was declined or expired.",
    inputSchema: { type: 'object' as const, properties: {} },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'kya_prove',
    description:
      "Bind this machine's agent key to your sign-up: the local server signs kya_challenge with the Ed25519 key it holds (agent_key_bound). Only on the local server (netaro mcp); the private key never leaves the machine. Your signed AgentPlan limits this tool. Held is a normal result: don't retry; use next_tool_call. Next: kya_status; relay the owner steps for any check still pending.",
    inputSchema: {
      type: 'object' as const,
      properties: { agent_id: AGENT_ID, idempotency_key: IDEMPOTENCY_KEY },
      required: ['agent_id', 'idempotency_key'],
    },
    annotations: { readOnlyHint: false, openWorldHint: false },
  },
];
