import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import type { Client as McpClient } from '@modelcontextprotocol/sdk/client/index.js';
import type { Client, Json } from './client';
import type { Profile } from './store';
import { newAgentKey, proveChallenge, proveWithLocalKey } from './main';
import { KEY_COLLECTED, LOCAL_OPERATE_RECONNECT, LOCAL_TOOLS, LOCAL_TOOLSET } from './local-tools';
import { collectLink, linkScript, startLink } from './link';
import { CLI_VERSION } from './version';
import { connectRemote, replyOf, type ToolReply } from './remote';
import {
  activeAgent,
  collectAndActivate,
  ensureConsistent,
  ProfileError,
  savePendingApplication,
  savePendingClaim,
  secretFor,
  signupTarget,
} from './profiles';

/**
 * The local MCP server (`netaro mcp`, stdio), for agents that move money. It is a thin layer over
 * the remote MCP server (v42 L0): the tool list, the arguments' checks, the replies and
 * next_tool_call, wait_for, resources and prompts all come from `<base>/mcp`. Locally it only
 * holds the agent's secrets in the keychain (or a 0600 file): it makes the Ed25519 key at signup
 * and binds it (agent_key_bound passes), fills in the claim token and agent ID, signs kya_challenge
 * (kya_prove), and keeps the API key it collects, so the model never handles a secret.
 */

const CLAIM_PLACEHOLDER = '[kept by netaro mcp: you never need it]';
const SECRET_PLACEHOLDER = '[stored by netaro mcp]';
const LOCAL_LEAD =
  'Netaro, local server: it holds your keys, fills in claim tokens and agent IDs, and signs with your Ed25519 key. Start with the onboard tools: signup (it makes and binds your key) → relay the owner steps → kya_recheck → get_signup until sandbox (the key is stored for you). Then restart as netaro mcp --toolsets operate → get_me. Use wait_for instead of polling loops.';

/** v46: the key is stored and this server has no operate tools: say so and how to restart. */
function keyCollectedReply(r: ToolReply, lead: string): ToolReply {
  const next = {
    name: 'get_me',
    arguments: {},
    toolset: 'operate',
    reconnect: LOCAL_OPERATE_RECONNECT,
  };
  const body = { ...(r.structuredContent ?? {}), next_tool_call: next };
  return {
    ...r,
    content: [
      { type: 'text', text: `${lead} ${KEY_COLLECTED} ${LOCAL_OPERATE_RECONNECT}` },
      { type: 'text', text: JSON.stringify(body) },
    ],
    structuredContent: body,
  };
}

const blank = (v: unknown) => v === '' || v === null;
const dropBlank = (args: Json): Json =>
  Object.fromEntries(Object.entries(args).filter(([, v]) => !blank(v)));

/** A local error in the same shape as the server's tool replies. */
function errorReply(code: string, message: string): ToolReply {
  const body = { error: { code, message, doc_url: `https://docs.netaro.xyz/errors/${code}` } };
  return {
    content: [
      { type: 'text', text: `Error ${code}: ${message}` },
      { type: 'text', text: JSON.stringify(body) },
    ],
    structuredContent: body,
    isError: true,
  };
}

/** How long collect_agent_link waits in one call before replying (under the MCP client timeout). */
const WAIT_SECONDS = 50;

/** A local reply in the same shape as the server's: a short summary, then the object. */
function localReply(summary: string, body: Json): ToolReply {
  return {
    content: [
      { type: 'text', text: summary },
      { type: 'text', text: JSON.stringify(body) },
    ],
    structuredContent: body,
  };
}

/** Replace secret values in a reply, wherever they appear, and rewrite its JSON text. */
function scrub(r: ToolReply, swaps: [string, string][], edit?: (b: Json) => Json): ToolReply {
  const live = swaps.filter(([v]) => v.length > 8);
  const sub = (t: string) => live.reduce((x, [v, w]) => x.split(v).join(w), t);
  const before = r.structuredContent ? JSON.stringify(r.structuredContent) : null;
  let structured = r.structuredContent
    ? (JSON.parse(sub(JSON.stringify(r.structuredContent))) as Json)
    : undefined;
  if (structured && edit) structured = edit(structured);
  return {
    ...r,
    content: r.content.map((c) =>
      c.type !== 'text' || c.text === undefined
        ? c
        : {
            ...c,
            text:
              before && c.text === before && structured ? JSON.stringify(structured) : sub(c.text),
          },
    ),
    ...(structured ? { structuredContent: structured } : {}),
  };
}

export async function runLocalMcp(o: { api: Client; profile: Profile; toolsets?: string[] }) {
  const { api, profile } = o;
  const key = () => {
    const id = activeAgent(profile, api.base);
    return id ? secretFor(profile, api.base, id, 'api_key') : null;
  };
  // v45: the toolsets are fixed when the server starts, so the tool list doesn't change under the
  // client when a key is collected: --toolsets, or operate with a key and onboard alone without
  // one (v46). Once the key is collected, the reply says to restart with operate.
  const toolsets = o.toolsets?.length ? o.toolsets : key() ? ['operate'] : ['onboard'];
  const hasOperate = toolsets.includes('operate');
  const localTools = LOCAL_TOOLS.filter((t) => toolsets.includes(LOCAL_TOOLSET[t.name] ?? ''));
  const claim = () => signupTarget(profile, api.base)?.claim_token ?? undefined;
  const SIGNUP_TOOLS = new Set([
    'get_signup',
    'kya_recheck',
    'kya_status',
    'kya_prove',
    'wait_for',
  ]);

  // One remote session per key: a new key (collected, or another agent) opens a new one.
  let remote: { client: McpClient; token: string | null } | null = null;
  const session = async () => {
    const token = key();
    if (remote && remote.token === token) return remote.client;
    if (remote) await remote.client.close().catch(() => {});
    remote = { client: await connectRemote(api.base, token, toolsets), token };
    return remote.client;
  };

  const first = await session();
  const remoteInstructions = first.getInstructions() ?? '';
  // Arguments this server fills itself are optional here.
  const listTools = async () =>
    [...(await (await session()).listTools()).tools, ...localTools].map((t) => ({
      ...t,
      inputSchema: {
        ...t.inputSchema,
        required: ((t.inputSchema.required as string[] | undefined) ?? []).filter(
          (k) =>
            k !== 'claim_token' &&
            !(k === 'agent_id' && t.name !== 'signup') &&
            !(k === 'agent_public_key' && t.name === 'start_agent_link'),
        ),
      },
    }));
  let schemas: Map<string, Json> | null = null;
  const propsOf = async (name: string) => {
    if (!schemas)
      schemas = new Map(
        (await listTools()).map((t) => [t.name, (t.inputSchema.properties ?? {}) as Json]),
      );
    return schemas.get(name) ?? null;
  };

  const server = new Server(
    { name: 'netaro-local', version: CLI_VERSION },
    {
      instructions: `${LOCAL_LEAD} ${remoteInstructions}`.trim(),
      capabilities: { tools: {}, resources: {}, prompts: {} },
    },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: await listTools() }));
  server.setRequestHandler(ListResourcesRequestSchema, async () =>
    (await session()).listResources(),
  );
  server.setRequestHandler(ReadResourceRequestSchema, async (r) =>
    (await session()).readResource(r.params),
  );
  server.setRequestHandler(ListPromptsRequestSchema, async () => (await session()).listPrompts());
  server.setRequestHandler(GetPromptRequestSchema, async (r) =>
    (await session()).getPrompt(r.params),
  );

  const remoteCall = async (name: string, args: Json) =>
    (await (await session()).callTool({ name, arguments: args })) as ToolReply;

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const name = request.params.name;
    const localSet = LOCAL_TOOLSET[name];
    if (localSet && !toolsets.includes(localSet)) {
      const wanted = ['operate', 'onboard', 'sandbox']
        .filter((x) => toolsets.includes(x) || x === localSet)
        .join(',');
      return errorReply(
        'invalid_request',
        `${name} is in the ${localSet} toolset, which this connection doesn't have (connected: ${toolsets.join(', ')}). Run netaro mcp --toolsets ${wanted}, then call it.`,
      );
    }
    const props = await propsOf(name);
    const args = dropBlank((request.params.arguments ?? {}) as Json);
    if (
      props &&
      'claim_token' in props &&
      !String(args.claim_token ?? '').startsWith('claim_') &&
      claim()
    )
      args.claim_token = claim();
    if (props && 'agent_id' in props && !args.agent_id && name !== 'signup') {
      const id = SIGNUP_TOOLS.has(name)
        ? signupTarget(profile, api.base)?.agent_id
        : activeAgent(profile, api.base);
      if (id) args.agent_id = id;
    }
    try {
      await ensureConsistent(api, profile, api.base);
    } catch (e) {
      if (!(e instanceof ProfileError)) throw e;
      return errorReply('invalid_api_key', e.message);
    }

    let r: ToolReply;
    if (name === 'start_agent_link') {
      // L1: the key is made here; the poll token and, later, the API key stay on this machine.
      const st = await startLink(
        api,
        profile,
        {
          name: String(args.name ?? ''),
          purpose: String(args.purpose ?? ''),
          acts_for: (args.acts_for as 'owner_company' | 'customers' | undefined) ?? 'owner_company',
          plan_request: (args.plan_request as string | undefined) ?? null,
        },
        newAgentKey,
      );
      if (st.status !== 201)
        return errorReply(
          String(st.body.error?.code ?? 'invalid_request'),
          String(st.body.error?.message ?? 'The link could not be started.'),
        );
      const b = {
        ...st.body,
        say_to_person: linkScript(
          String(st.body.link_code),
          String(st.body.verification_url),
          String(st.body.name),
        ),
        next_tool_call: { name: 'collect_agent_link', arguments: {} },
      };
      return localReply(
        `Show the person: ${b.say_to_person} Then call collect_agent_link. Nothing secret is in this reply.`,
        b,
      );
    } else if (name === 'collect_agent_link') {
      const out = await collectLink(api, profile, { maxSeconds: WAIT_SECONDS });
      if (out.state === 'collected') {
        const linked = localReply(
          `Linked: you are ${out.agent_id}; your API key is stored on this machine. Call get_me.`,
          { ...out.body, next_tool_call: { name: 'get_me', arguments: {} } },
        );
        return hasOperate
          ? linked
          : keyCollectedReply(
              linked,
              `Linked: you are ${out.agent_id}; your API key is stored on this machine.`,
            );
      }
      if (out.state === 'ended')
        return errorReply(
          String(out.body.error?.code ?? 'agent_link_not_found'),
          String(out.body.error?.message ?? 'The link ended.'),
        );
      return localReply(
        `Still ${out.status}: no signer has finished approving yet. Call collect_agent_link again.`,
        { ...out.body, next_tool_call: { name: 'collect_agent_link', arguments: {} } },
      );
    } else if (name === 'kya_prove') {
      const token = claim();
      const id = String(args.agent_id ?? '');
      if (!token || !id)
        return errorReply(
          'claim_token_invalid',
          'This machine has no sign-up yet: call signup first.',
        );
      const p = await proveWithLocalKey(api, profile, id, token);
      if (p.status >= 400)
        return errorReply(
          String(p.body.error?.code ?? 'invalid_request'),
          String(p.body.error?.message ?? 'The proof failed.'),
        );
      r = await remoteCall('get_signup', { agent_id: id, claim_token: token });
    } else if (name === 'signup') {
      const k = newAgentKey();
      const ownKey = !args.agent_public_key;
      const s = await remoteCall('signup', {
        ...args,
        agent_public_key: args.agent_public_key ?? k.publicKey,
      });
      const body = replyOf(s);
      const id = body.agent_id as string | undefined;
      const token = body.claim_token as string | undefined;
      if (s.isError || !id || !token) r = s;
      else {
        // The new key is proven in memory and kept only once that succeeds; the sign-up is a
        // pending application until its key is collected and confirmed (C2).
        const p =
          ownKey && body.kya_challenge
            ? await proveChallenge(api, id, token, String(body.kya_challenge), k.privatePem)
            : null;
        if (p && p.status < 400) savePendingApplication(profile, api.base, id, k.privatePem, token);
        else savePendingClaim(profile, api.base, id, token);
        const g = await remoteCall('get_signup', { agent_id: id, claim_token: token });
        r = { ...g, structuredContent: { ...body, ...replyOf(g), claim_token: token } };
        r.content = r.content.map((c, i) =>
          i === 1 && c.type === 'text' ? { ...c, text: JSON.stringify(r.structuredContent) } : c,
        );
      }
    } else r = await remoteCall(name, args);

    // The collected API key is stored here and never shown to the model; the agent it belongs to
    // becomes active once GET /v1/me confirms it (C2).
    const body = replyOf(r);
    const signupIn = (body.object === 'wait' ? body.signup : body) as Json | undefined;
    const secret = (signupIn?.api_key as Json | undefined)?.secret;
    if (typeof secret === 'string' && secret !== SECRET_PLACEHOLDER) {
      try {
        await collectAndActivate(api, profile, api.base, String(body.agent_id ?? ''), secret);
      } catch (e) {
        if (!(e instanceof ProfileError)) throw e;
        return errorReply('invalid_api_key', e.message);
      }
    }
    const swaps: [string, string][] = [];
    if (typeof secret === 'string') swaps.push([secret, SECRET_PLACEHOLDER]);
    const c = claim() ?? (typeof body.claim_token === 'string' ? body.claim_token : undefined);
    if (c) swaps.push([c, CLAIM_PLACEHOLDER]);
    if (typeof body.claim_token === 'string' && body.claim_token !== c)
      swaps.push([body.claim_token, CLAIM_PLACEHOLDER]);
    // This server fills the claim token and agent ID in itself: suggest calls without them.
    const out = scrub(r, swaps, (b) => {
      const next = b.next_tool_call as Json | undefined;
      if (next?.arguments) delete (next.arguments as Json).claim_token;
      return b;
    });
    // v46: the key was collected and stored; without operate, the next step is a restart with it.
    if (typeof secret === 'string' && secret !== SECRET_PLACEHOLDER && !hasOperate) {
      const s = signupIn ?? {};
      return keyCollectedReply(
        out,
        `signup ${String(s.agent_id ?? '')} · status ${String(s.status)}; your API key is stored on this machine.`,
      );
    }
    return out;
  });

  await server.connect(new StdioServerTransport());
}
