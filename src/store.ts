import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

/**
 * Where the CLI keeps things. Settings (the profile's base URL, agent ID) in
 * ~/.config/netaro/config.json. Secrets (API key, claim token, the agent's Ed25519 private key) in
 * the OS keychain where available (macOS `security`, fed on stdin so no secret is ever in a
 * process's arguments), else ~/.config/netaro/secrets-<profile>.json with 0600 permissions.
 * Secrets are never printed or logged.
 */

export type Profile = 'sandbox' | 'live';
/** person_session: a signed-in person's session (netaro signin), for the person-only commands. */
export const SECRET_NAMES = [
  'api_key',
  'claim_token',
  'agent_private_key',
  'person_session',
  /** L1: an agent link's poll token, until its key is collected. */
  'link_poll_token',
  /** 22 Dec: an access request's poll token (acr_poll_…), until the request is used. */
  'access_poll_token',
] as const;
export type SecretName = (typeof SECRET_NAMES)[number];

/**
 * One environment's settings. Since v31 (C2) an environment holds several agents, each scoped by
 * API base and agent ID with its own secret slot; one is active and at most one sign-up is a
 * pending application. Older files have only base_url and agent_id (secrets in the
 * environment's own slot): src/profiles.ts reads those as a legacy profile.
 */
export interface ProfileConfig {
  base_url?: string;
  /** The active agent: the one whose API key commands use. */
  agent_id?: string;
  version?: 2;
  /** A sign-up in progress, not active until its key is collected and confirmed. */
  pending?: { agent_id: string; base_url: string } | null;
  /** Every agent this machine signed up or collected a key for, by slot. */
  agents?: Record<string, { agent_id: string; base_url: string; added_at: string }>;
  /**
   * The agent of a pre-v31 profile whose API key is still in the environment's own slot and not
   * yet confirmed as its own (moved into its scoped slot once GET /v1/me confirms it).
   */
  legacy_agent?: string | null;
  /** L1: an agent link started on this machine and not collected yet (its secrets: link-<id>). */
  pending_link?: {
    id: string;
    base_url: string;
    link_code: string;
    expires_at: string;
    interval: number;
    kya_challenge: string;
    name: string;
  } | null;
  /** 22 Dec: the access request made from this machine (its poll token: access-<id>). */
  pending_access?: { id: string; base_url: string; created_at: string } | null;
}

const dir = () => process.env.NETARO_CONFIG_DIR ?? join(homedir(), '.config', 'netaro');
const configFile = () => join(dir(), 'config.json');

function ensureDir() {
  if (!existsSync(dir())) mkdirSync(dir(), { recursive: true, mode: 0o700 });
}

export function readConfig(): Record<string, ProfileConfig> {
  try {
    return JSON.parse(readFileSync(configFile(), 'utf8')) as Record<string, ProfileConfig>;
  } catch {
    return {};
  }
}
/** One complete snapshot, renamed into place: a crash mid-write never leaves half a file. */
function writeJson(file: string, value: unknown) {
  const temp = `${file}.${randomUUID()}`;
  writeFileSync(temp, JSON.stringify(value, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
  renameSync(temp, file);
  chmodSync(file, 0o600);
}
export function writeProfile(profile: Profile, patch: ProfileConfig) {
  ensureDir();
  const all = readConfig();
  all[profile] = { ...all[profile], ...patch };
  writeJson(configFile(), all);
}

const useKeychain = () => process.platform === 'darwin' && process.env.NETARO_KEYCHAIN !== 'off';
const service = (p: string) => `${process.env.NETARO_KEYCHAIN_SERVICE ?? 'xyz.netaro.cli'}.${p}`;
/**
 * Keychain values are stored base64-encoded with a `b64:` prefix: `security -i` reads its command
 * one line at a time, so a multi-line secret (the PEM private key) would otherwise be cut at the
 * first newline. Values written before this encoding (single-line keys and tokens) read as-is.
 */
const B64 = 'b64:';
const encode = (v: string) => B64 + Buffer.from(v, 'utf8').toString('base64');
const decode = (v: string) =>
  v.startsWith(B64) ? Buffer.from(v.slice(B64.length), 'base64').toString('utf8') : v;
function keychainGet(profile: string, name: SecretName): string | null {
  const r = spawnSync(
    'security',
    ['find-generic-password', '-s', service(profile), '-a', name, '-w'],
    {
      encoding: 'utf8',
    },
  );
  return r.status === 0 ? decode(r.stdout.replace(/\n$/, '')) : null;
}
const quote = (s: string) => `"${s.replace(/(["\\])/g, '\\$1')}"`;

/** A keychain that refused a secret: from then on this run says where it really went. */
let keychainRefused = false;
let said = false;
export const secretBackend = () =>
  useKeychain() && !keychainRefused
    ? 'macOS keychain'
    : `${dir()} (plain-text files only your user can read, 0600)`;

/** Never a secret in plain text without saying so: once per run, on stderr (stdout can be JSON). */
function sayPlainText(file: string) {
  if (said) return;
  said = true;
  console.error(
    `Note: ${useKeychain() ? 'the macOS keychain refused this secret' : 'no OS keychain is in use here'}, so this secret is kept in plain text in ${file}, readable only by your user (0600). Set NETARO_CONFIG_DIR to keep it somewhere else.`,
  );
}

/** Before asking for a secret that is shown once: make sure there is somewhere to keep it. */
export function ensureStore() {
  const probe = join(dir(), `.probe-${randomUUID()}`);
  try {
    ensureDir();
    writeFileSync(probe, '', { mode: 0o600, flag: 'wx' });
    unlinkSync(probe);
  } catch (e) {
    throw new Error(
      `Can't write to ${dir()} (${(e as NodeJS.ErrnoException).code}), so nothing was sent: there would be nowhere to keep what comes back. Set NETARO_CONFIG_DIR to a folder you can write to.`,
      { cause: e },
    );
  }
}

/** slot: an environment (legacy layout, the person session) or an agent's scoped slot. */
export function getSecret(profile: string, name: SecretName): string | null {
  if (useKeychain()) {
    const v = keychainGet(profile, name);
    if (v !== null) return v;
  }
  try {
    const all = JSON.parse(readFileSync(join(dir(), `secrets-${profile}.json`), 'utf8')) as Record<
      string,
      string
    >;
    return all[name] ?? null;
  } catch {
    return null;
  }
}

export function setSecret(profile: string, name: SecretName, value: string) {
  if (useKeychain()) {
    // `security -i` reads the command from stdin: the secret never appears in argv.
    const r = spawnSync('security', ['-i'], {
      input: `add-generic-password -U -s ${quote(service(profile))} -a ${quote(name)} -w ${quote(encode(value))}\n`,
      encoding: 'utf8',
    });
    // Read it back: only a value that round-trips counts as stored; otherwise use the 0600 file.
    if (r.status === 0 && keychainGet(profile, name) === value) return;
    keychainRefused = true;
  }
  ensureDir();
  const file = join(dir(), `secrets-${profile}.json`);
  sayPlainText(file);
  let all: Record<string, string> = {};
  try {
    all = JSON.parse(readFileSync(file, 'utf8')) as Record<string, string>;
  } catch {
    /* first secret */
  }
  all[name] = value;
  writeJson(file, all);
}
