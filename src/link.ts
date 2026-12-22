import { createPrivateKey, sign } from 'node:crypto';
import type { Client, Json, Reply } from './client';
import { collectAndActivate, slotOf } from './profiles';
import { getSecret, readConfig, setSecret, writeProfile, type Profile } from './store';

/**
 * Agent link, the agent's side (L1), shared by `netaro link` and the local MCP server's
 * start_agent_link and collect_agent_link. It only calls the public REST API:
 * POST /v1/agent_links and GET /v1/agent_links/{id}. The Ed25519 key is made here and never
 * leaves this machine; the poll token and the API key go straight into the keychain (or a 0600
 * file) and are never printed or returned to a chat.
 */

export interface LinkStart {
  name: string;
  purpose: string;
  acts_for?: 'owner_company' | 'customers';
  plan_request?: string | null;
}

const norm = (b: string) => b.replace(/\/$/, '');
const linkSlot = (id: string) => `link-${id}`;

export function pendingLink(env: Profile, base: string) {
  const p = readConfig()[env]?.pending_link;
  return p && norm(p.base_url) === norm(base) ? p : null;
}

/** Ask to join a business. Returns what to show the person: the code and where to enter it. */
export async function startLink(
  api: Client,
  env: Profile,
  input: LinkStart,
  newKey: () => { publicKey: string; privatePem: string },
): Promise<Reply> {
  const key = newKey();
  const r = await api.call('POST', '/v1/agent_links', {
    body: {
      name: input.name,
      purpose: input.purpose,
      acts_for: input.acts_for ?? 'owner_company',
      ...(input.plan_request ? { plan_request: input.plan_request } : {}),
      agent_public_key: key.publicKey,
    },
  });
  if (r.status !== 201) return r;
  const b = r.body;
  setSecret(linkSlot(b.id), 'agent_private_key', key.privatePem);
  setSecret(linkSlot(b.id), 'link_poll_token', b.poll_token);
  writeProfile(env, {
    pending_link: {
      id: b.id,
      base_url: norm(api.base),
      link_code: b.link_code,
      expires_at: b.expires_at,
      interval: b.interval,
      kya_challenge: b.kya_challenge,
      name: b.name,
    },
  });
  return { ...r, body: { ...b, poll_token: '[stored by netaro]' } };
}

export type CollectOutcome =
  | { state: 'waiting'; status: string; body: Json; interval: number }
  | { state: 'collected'; agent_id: string; body: Json }
  | { state: 'ended'; body: Json; status: number };

/** One poll. Signs kya_challenge on every poll once approved; stores the key when it arrives. */
export async function pollLink(api: Client, env: Profile): Promise<CollectOutcome> {
  const p = pendingLink(env, api.base);
  if (!p) {
    return {
      state: 'ended',
      status: 404,
      body: {
        error: {
          code: 'agent_link_not_found',
          message: 'No agent link was started on this machine. Start one with netaro link.',
        },
      },
    };
  }
  const token = getSecret(linkSlot(p.id), 'link_poll_token');
  const pem = getSecret(linkSlot(p.id), 'agent_private_key');
  if (!token || !pem) {
    return {
      state: 'ended',
      status: 404,
      body: {
        error: {
          code: 'agent_link_not_found',
          message: 'The link’s secrets are missing on this machine. Start a new link.',
        },
      },
    };
  }
  const proof = sign(null, Buffer.from(p.kya_challenge, 'utf8'), createPrivateKey(pem)).toString(
    'base64',
  );
  const r = await api.call('GET', `/v1/agent_links/${p.id}`, {
    headers: { 'netaro-poll-token': token, 'netaro-key-proof': proof },
  });
  if (r.status === 429 && r.body.error?.code === 'slow_down') {
    const interval = Number(r.body.error.retry_after ?? p.interval + 5);
    writeProfile(env, { pending_link: { ...p, interval } });
    return { state: 'waiting', status: 'slow_down', body: r.body, interval };
  }
  if (r.status >= 400) {
    writeProfile(env, { pending_link: null });
    return { state: 'ended', body: r.body, status: r.status };
  }
  const b = r.body;
  if (b.status === 'collected' && b.api_key?.secret && b.agent_id) {
    // The key belongs to the new agent's own slot, with the Ed25519 key that is now bound.
    const slot = slotOf(env, api.base, b.agent_id);
    setSecret(slot, 'agent_private_key', pem);
    await collectAndActivate(api, env, api.base, b.agent_id, b.api_key.secret);
    writeProfile(env, { pending_link: null });
    const safe = { ...b, api_key: { ...b.api_key, secret: '[stored by netaro]' } };
    return { state: 'collected', agent_id: b.agent_id, body: safe };
  }
  return { state: 'waiting', status: b.status, body: b, interval: b.interval ?? p.interval };
}

/**
 * Poll until something changes for the agent (collected, declined, expired) or maxSeconds pass,
 * keeping the server's interval. onWait reports each waiting status.
 */
export async function collectLink(
  api: Client,
  env: Profile,
  o: {
    maxSeconds: number;
    onWait?: (status: string) => void;
    sleep?: (ms: number) => Promise<void>;
  },
): Promise<CollectOutcome> {
  const sleep = o.sleep ?? ((ms: number) => new Promise((res) => setTimeout(res, ms)));
  const until = Date.now() + o.maxSeconds * 1000;
  let last: CollectOutcome = await pollLink(api, env);
  while (last.state === 'waiting' && Date.now() + last.interval * 1000 <= until) {
    o.onWait?.(last.status);
    await sleep(last.interval * 1000);
    last = await pollLink(api, env);
  }
  return last;
}

/** The lines to show the person (never anything secret). */
export function linkScript(code: string, url: string, name: string, business?: string) {
  return `Open ${url.replace(/^https?:\/\//, '')} and enter ${code}. I'm asking to join ${business ?? 'your business'} as '${name}'.`;
}
