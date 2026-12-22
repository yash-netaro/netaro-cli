import { randomUUID } from 'node:crypto';
import { CLI_VERSION } from './version';

/** The API over HTTP: the same calls an agent makes, with an Idempotency-Key on every write. */

export type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
export interface Reply {
  status: number;
  body: Json;
  idempotencyKey: string | null;
  /** The session cookie a sign-in sets (name=value), else null. */
  setCookie?: string | null;
}

export class TimeoutError extends Error {
  override name = 'TimeoutError';
  constructor(readonly idempotencyKey: string | null) {
    super('The request timed out.');
  }
}

/** The API couldn't be reached, or what answered isn't it. The message is for the person or agent. */
export class UnreachableError extends Error {
  override name = 'UnreachableError';
  constructor(
    message: string,
    /** Set when a write may have reached the API: retry with this key and nothing runs twice. */
    readonly idempotencyKey: string | null = null,
  ) {
    super(message);
  }
}

const CHECK =
  'Check your internet connection, and the address if you set one (--base or NETARO_BASE_URL).';
/** Failures before anything was sent. */
const NOT_SENT: Record<string, string> = {
  ENOTFOUND: 'its name was not found',
  EAI_AGAIN: 'its name could not be looked up',
  ECONNREFUSED: 'the connection was refused',
  ENETUNREACH: 'there is no network',
  EHOSTUNREACH: 'there is no route to it',
  UND_ERR_CONNECT_TIMEOUT: 'the connection timed out',
};

/** fetch says only "fetch failed"; the reason is in its cause (or its cause's first error). */
export function unreachable(base: string, e: unknown, key: string | null = null): UnreachableError {
  const cause = (e as { cause?: { code?: string; message?: string; errors?: { code?: string }[] } })
    .cause;
  const code = cause?.code ?? cause?.errors?.[0]?.code ?? '';
  const host = new URL(base).host;
  if (NOT_SENT[code])
    return new UnreachableError(`Can't reach ${host}: ${NOT_SENT[code]}. ${CHECK}`);
  if (cause?.message === 'bad port')
    return new UnreachableError(
      `${host} isn't an address a browser or this command can use. ${CHECK}`,
    );
  if (/CERT|SSL|TLS/i.test(code))
    return new UnreachableError(
      `Can't make a private connection to ${host} (${code}). Nothing was sent. Check the address and this machine's clock and certificates.`,
    );
  return new UnreachableError(
    `The connection to ${host} failed${code ? ` (${code})` : ''}. ${CHECK}`,
    key,
  );
}

export const notNetaro = (base: string, status: number, key: string | null) =>
  status >= 500
    ? new UnreachableError(
        `${new URL(base).host} is having trouble (HTTP ${status}). Try again in a minute.`,
        key,
      )
    : new UnreachableError(
        `${new URL(base).host} answered (HTTP ${status}), but not as the Netaro API. Check the address: the sandbox is https://api.netaro.xyz.`,
      );

export function client(base: string, opts: { timeoutMs?: number } = {}) {
  /** True once this address has answered as the Netaro API. */
  const seen = { answered: false };
  async function call(
    method: 'GET' | 'POST' | 'PATCH',
    path: string,
    o: {
      body?: unknown;
      token?: string | null;
      idempotencyKey?: string;
      /** A person's session cookie (name=value) for the person-only calls. */
      cookie?: string | null;
      /** Which agent of the person's business a person-only call acts on (Netaro-Agent). */
      agent?: string | null;
      /** Extra headers (agent link polling: Netaro-Poll-Token, Netaro-Key-Proof). */
      headers?: Record<string, string>;
    } = {},
  ): Promise<Reply> {
    const key = method !== 'GET' ? (o.idempotencyKey ?? randomUUID()) : null;
    const headers: Record<string, string> = {
      accept: 'application/json',
      'user-agent': `netaro-cli/${CLI_VERSION}`,
    };
    if (o.token) headers.authorization = `Bearer ${o.token}`;
    if (o.cookie) headers.cookie = o.cookie;
    if (o.agent) headers['netaro-agent'] = o.agent;
    if (key) headers['idempotency-key'] = key;
    Object.assign(headers, o.headers ?? {});
    if (method !== 'GET') headers['content-type'] = 'application/json';
    let res: Response;
    try {
      res = await fetch(`${base}${path}`, {
        method,
        headers,
        ...(method !== 'GET' ? { body: JSON.stringify(o.body ?? {}) } : {}),
        signal: AbortSignal.timeout(opts.timeoutMs ?? 30_000),
      });
    } catch (e) {
      if ((e as Error).name === 'TimeoutError' || (e as Error).name === 'AbortError')
        throw new TimeoutError(key);
      throw unreachable(base, e, key);
    }
    const body = (await res.json().catch(() => null)) as Json | null;
    if (!body || typeof body !== 'object' || (res.status >= 400 && !body.error))
      throw notNetaro(base, res.status, key);
    seen.answered = true;
    const set = res.headers.get('set-cookie');
    return {
      status: res.status,
      body,
      idempotencyKey: key,
      setCookie: set ? set.split(';')[0]! : null,
    };
  }
  return { call, base, seen };
}
export type Client = ReturnType<typeof client>;
