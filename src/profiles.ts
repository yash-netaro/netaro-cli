import { createHash } from 'node:crypto';
import type { Client } from './client';
import {
  getSecret,
  readConfig,
  setSecret,
  writeProfile,
  type Profile,
  type ProfileConfig,
  type SecretName,
} from './store';

/**
 * One agent per profile (C2, 14 Dec): the profile activation both local clients share (the CLI
 * and `netaro mcp`).
 *
 * - An agent's secrets live in a slot scoped by environment, API base and agent ID.
 * - A sign-up in progress is a pending application, kept apart from the active agent. Its key is
 *   stored only after its proof succeeds.
 * - The new agent becomes active in one switch, only after its API key is collected and
 *   GET /v1/me with that key names the same agent. A restart between collecting and switching
 *   resumes at the confirmation.
 * - Before acting with the active key, the clients check that the key's agent is the profile's
 *   agent, and refuse with a fix when it isn't (profiles written by netaro before v31 could mix
 *   two agents: the check splits them so `netaro use` can repair the profile).
 */

export class ProfileError extends Error {
  override name = 'ProfileError';
}

const norm = (base: string) => base.replace(/\/$/, '');
/** The secret slot for one agent on one API in one environment. */
export const slotOf = (env: Profile, base: string, agentId: string) =>
  `${env}-${createHash('sha256')
    .update(`${norm(base)}|${agentId}`)
    .digest('hex')
    .slice(0, 16)}`;

const now = () => new Date().toISOString();
const cfg = (env: Profile): ProfileConfig => readConfig()[env] ?? {};

/** A profile from before v31: one agent, its secrets in the environment's own slot. */
const isLegacy = (c: ProfileConfig) => c.version !== 2 && Boolean(c.agent_id);

const key = (env: Profile, base: string, agentId: string) => slotOf(env, base, agentId);

/** Record an agent as known on this machine (no activation). */
function remember(env: Profile, base: string, agentId: string) {
  const c = cfg(env);
  const agents = { ...(c.agents ?? {}) };
  const k = key(env, base, agentId);
  agents[k] ??= { agent_id: agentId, base_url: norm(base), added_at: now() };
  return agents;
}

export interface ProfileRow {
  agent_id: string;
  base_url: string;
  active: boolean;
  pending: boolean;
  has_key: boolean;
}

/** Every agent this machine knows in an environment, for `netaro profiles`. */
export function listProfiles(env: Profile): ProfileRow[] {
  const c = cfg(env);
  const rows = new Map<string, ProfileRow>();
  const add = (agentId: string, base: string) => {
    const k = key(env, base, agentId);
    if (!rows.has(k))
      rows.set(k, {
        agent_id: agentId,
        base_url: norm(base),
        active: false,
        pending: false,
        has_key: Boolean(secretFor(env, base, agentId, 'api_key')),
      });
    return rows.get(k)!;
  };
  for (const a of Object.values(c.agents ?? {})) add(a.agent_id, a.base_url);
  if (c.agent_id && c.base_url) add(c.agent_id, c.base_url).active = true;
  if (c.pending) add(c.pending.agent_id, c.pending.base_url).pending = true;
  return [...rows.values()];
}

/** A secret of one agent: its scoped slot, or the environment's slot for a legacy profile. */
export function secretFor(
  env: Profile,
  base: string,
  agentId: string,
  name: SecretName,
): string | null {
  const scoped = getSecret(slotOf(env, base, agentId), name);
  if (scoped !== null) return scoped;
  const c = cfg(env);
  const legacy = isLegacy(c) ? c.agent_id : c.legacy_agent;
  if (legacy === agentId && norm(c.base_url ?? base) === norm(base)) return getSecret(env, name);
  return null;
}

/** The active agent on this API, if any. A profile selected on another API is not active here. */
export function activeAgent(env: Profile, base: string): string | null {
  const c = cfg(env);
  if (!c.agent_id) return null;
  if (c.base_url && norm(c.base_url) !== norm(base)) return null;
  return c.agent_id;
}

/** The sign-up in progress on this API, if any. */
export function pendingApplication(env: Profile, base: string): string | null {
  const p = cfg(env).pending;
  return p && norm(p.base_url) === norm(base) ? p.agent_id : null;
}

/** Which sign-up the sign-up commands act on: the pending application, else the active agent. */
export function signupTarget(env: Profile, base: string) {
  const id = pendingApplication(env, base) ?? activeAgent(env, base);
  if (!id) return null;
  return { agent_id: id, claim_token: secretFor(env, base, id, 'claim_token') };
}

/**
 * After a sign-up's proof succeeded: keep its key and claim token in its own slot and make it the
 * pending application. The active agent (if any) stays active.
 */
export function savePendingApplication(
  env: Profile,
  base: string,
  agentId: string,
  privatePem: string,
  claimToken: string,
) {
  const slot = slotOf(env, base, agentId);
  setSecret(slot, 'agent_private_key', privatePem);
  setSecret(slot, 'claim_token', claimToken);
  if (isLegacy(cfg(env))) writeProfile(env, migrateLegacy(env, cfg(env)));
  const c = cfg(env);
  writeProfile(env, {
    version: 2,
    agents: remember(env, base, agentId),
    pending: { agent_id: agentId, base_url: norm(base) },
    // First agent on this machine: nothing is active yet, and the base is this API.
    ...(c.agent_id ? {} : { base_url: norm(base) }),
  });
}

/** A sign-up created without a local key to prove (a key already bound elsewhere). */
export function savePendingClaim(env: Profile, base: string, agentId: string, claimToken: string) {
  setSecret(slotOf(env, base, agentId), 'claim_token', claimToken);
  if (isLegacy(cfg(env))) writeProfile(env, migrateLegacy(env, cfg(env)));
  const c = cfg(env);
  writeProfile(env, {
    version: 2,
    agents: remember(env, base, agentId),
    pending: { agent_id: agentId, base_url: norm(base) },
    ...(c.agent_id ? {} : { base_url: norm(base) }),
  });
}

/** Copy a legacy profile's secrets into its agent's scoped slot (the legacy slot is left alone). */
function migrateLegacy(env: Profile, c: ProfileConfig): ProfileConfig {
  const base = norm(c.base_url ?? 'https://api.netaro.xyz');
  const id = c.agent_id!;
  const slot = slotOf(env, base, id);
  for (const name of ['claim_token', 'agent_private_key'] as const) {
    const v = getSecret(env, name);
    if (v !== null && getSecret(slot, name) === null) setSecret(slot, name, v);
  }
  // The API key is not copied: in a legacy profile it may belong to another agent. It stays readable
  // as this agent's (legacy_agent) until ensureConsistent confirms whose it is.
  return {
    version: 2,
    base_url: base,
    agent_id: id,
    agents: remember(env, base, id),
    legacy_agent: id,
  };
}

/** Make an agent with a collected key active, in one write. */
function activate(env: Profile, base: string, agentId: string) {
  const c = cfg(env);
  writeProfile(env, {
    version: 2,
    base_url: norm(base),
    agent_id: agentId,
    agents: remember(env, base, agentId),
    pending:
      c.pending && c.pending.agent_id === agentId && norm(c.pending.base_url) === norm(base)
        ? null
        : (c.pending ?? null),
  });
}

/**
 * A one-time key arrived for a sign-up on this machine: store it in that agent's slot, confirm
 * with GET /v1/me that the key is that agent's, then switch to it. Returns the agent now active.
 */
export async function collectAndActivate(
  api: Client,
  env: Profile,
  base: string,
  agentId: string,
  secret: string | null,
): Promise<{ activated: boolean; reason?: string }> {
  const slot = slotOf(env, base, agentId);
  if (secret) setSecret(slot, 'api_key', secret);
  const k = secret ?? getSecret(slot, 'api_key');
  if (!k) return { activated: false, reason: 'no_key' };
  const me = await api.call('GET', '/v1/me', { token: k });
  const id = (me.body.agent as { id?: string } | undefined)?.id;
  if (me.status >= 400 || id !== agentId)
    throw new ProfileError(
      `The collected key does not answer as ${agentId} (GET /v1/me: ${id ?? `HTTP ${me.status}`}). Nothing was switched; the active agent is unchanged. Run netaro key collect again; if this repeats, ask a person to reissue the key in the approvals app.`,
    );
  activate(env, base, agentId);
  return { activated: true };
}

/** `netaro use <agent_id>`: switch to an agent that has a collected key on this API. */
export function useAgent(env: Profile, base: string, agentId: string) {
  if (!secretFor(env, base, agentId, 'api_key')) {
    const pending = pendingApplication(env, base) === agentId;
    throw new ProfileError(
      pending
        ? `${agentId} is still a sign-up in progress here: run netaro key collect once Netaro approves it; it becomes active then.`
        : `No key for ${agentId} on ${norm(base)} on this machine. netaro profiles lists the agents you can use.`,
    );
  }
  if (getSecret(slotOf(env, base, agentId), 'api_key') === null) {
    // A legacy profile's own key: move it into the scoped slot as it becomes a v31 profile.
    setSecret(slotOf(env, base, agentId), 'api_key', secretFor(env, base, agentId, 'api_key')!);
  }
  activate(env, base, agentId);
}

const checked = new Set<string>();
/**
 * Before acting with the active key: GET /v1/me must name the profile's agent. A mismatch (only a
 * profile written before v31 can have one) is refused, and the two agents are recorded apart so
 * `netaro use` fixes it. Checked once per process per agent.
 */
export async function ensureConsistent(api: Client, env: Profile, base: string) {
  const id = activeAgent(env, base);
  if (!id) return null;
  const k = secretFor(env, base, id, 'api_key');
  if (!k) return null;
  const tag = `${env}|${norm(base)}|${id}`;
  if (checked.has(tag)) return k;
  const me = await api.call('GET', '/v1/me', { token: k });
  const owner = (me.body.agent as { id?: string } | undefined)?.id;
  if (me.status < 400 && owner && owner !== id) {
    const c = cfg(env);
    // Split the mixed legacy profile: the key goes to the agent it belongs to.
    setSecret(slotOf(env, base, owner), 'api_key', k);
    const patch: ProfileConfig = {
      version: 2,
      base_url: norm(base),
      agent_id: owner,
      agents: { ...remember(env, base, owner), ...remember(env, base, id) },
      pending: { agent_id: id, base_url: norm(base) },
    };
    if (isLegacy(c) || c.legacy_agent) {
      for (const name of ['claim_token', 'agent_private_key'] as const) {
        const v = getSecret(env, name);
        if (v !== null && getSecret(slotOf(env, base, id), name) === null)
          setSecret(slotOf(env, base, id), name, v);
      }
    }
    // Recorded apart, but not switched: nothing acts until the person chooses.
    writeProfile(env, { ...patch, agent_id: undefined, legacy_agent: null });
    throw new ProfileError(
      `This profile names ${id}, but its saved API key belongs to ${owner}. Nothing was done. To act as ${owner}: netaro use ${owner}. ${id}'s sign-up continues with netaro kya status and netaro key collect once Netaro approves it.`,
    );
  }
  if (me.status < 400 && owner === id && getSecret(slotOf(env, base, id), 'api_key') === null) {
    // Confirmed: the legacy key is this agent's; it moves into the agent's own slot.
    setSecret(slotOf(env, base, id), 'api_key', k);
    if (cfg(env).legacy_agent === id) writeProfile(env, { legacy_agent: null });
  }
  checked.add(tag);
  return k;
}
