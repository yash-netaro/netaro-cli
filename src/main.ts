import { generateKeyPairSync, createPrivateKey, sign } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { parseArgs } from 'node:util';
import {
  client,
  TimeoutError,
  unreachable,
  UnreachableError,
  type Client,
  type Json,
  type Reply,
} from './client';
import { CLI_VERSION } from './version';
import {
  ensureStore,
  getSecret,
  readConfig,
  secretBackend,
  setSecret,
  writeProfile,
  type Profile,
} from './store';
import {
  activeAgent,
  collectAndActivate,
  ensureConsistent,
  listProfiles,
  pendingApplication,
  ProfileError,
  savePendingApplication,
  savePendingClaim,
  secretFor,
  signupTarget,
  useAgent,
} from './profiles';
import { callRemote, replyOf, WAIT_MAX_SECONDS } from './remote';
import { collectLink, linkScript, pendingLink, startLink } from './link';

type WaitKind = 'payment' | 'payout' | 'approval' | 'plan_change' | 'kya';

/**
 * netaro: the command line for people and agents. A thin client: every command is one or two API
 * calls, nothing the API doesn't do. Readable output by default; --json prints the API object
 * unchanged. A held result is a normal result (exit 10), not an error.
 */

export const EXIT = {
  ok: 0,
  error: 1,
  usage: 2,
  held: 10,
  pending_approval: 11,
  kyb_due: 12,
  /** C3 (v31): sent, waiting for the bank. Not paid yet: wait on the same ID, never pay again. */
  in_flight: 13,
  /** C3 (v31): the payment or payout failed, was returned, or was declined. */
  unsuccessful: 14,
} as const;

export const HELP = `netaro — Netaro from the command line (sandbox by default)

Usage: netaro <command> [options]

Joining a business
  link                        Ask to join a business with a code a person enters at app.netaro.xyz/link:
                              --name "AP agent" --purpose "Pay supplier invoices." [--acts-for]
                              [--plan-request "…"]. Makes the agent's key here, waits for a signer's
                              passkey approval, then stores the API key (never printed)
  link collect                Keep waiting for a link started here (after an interruption)

Early access
  request-access              Ask Netaro for access for the company you work for: --work-email (your
                              person's) --company --website --uses a,b [--purpose] --agent-name
                              --built-with --acts-for --own-words "…". Netaro emails your person to
                              confirm; the poll token is stored here, never printed
  access-status [acr_…]       The request's status and what to do next; once approved, netaro signup
                              uses it

Sign-up and KYA
  signup                      Sign up an agent, one question at a time, answered for the agent
                              (b: back; a summary before anything is sent). Makes an Ed25519 key here, sends only the public half,
                              proves it, keeps the claim token. Without a terminal: flags or
                              --answers file.json: --owner-email --company --website
                              --registered-country us|other [--registered-country-code] --uses a,b
                              [--payout-currencies-interest] --acts-for --expected-monthly-volume
                              --agent-name --built-with [--purpose] --source
  kya status                  The KYA report: each check with its evidence, and the flags
  kya prove                   Sign kya_challenge with this machine's agent key (agent_key_bound)
  kya recheck                 Run the domain check again, once the domain token is published
  kya domain-token            The domain token, with the file and DNS TXT record to publish
  key collect                 Collect the API key once Netaro approves (stored, never printed); the
                              new agent becomes active once GET /v1/me confirms the key is its own
  profiles                    The agents this machine knows here: active, pending sign-up, key or not
  use <agt_…>                 Switch the active agent (one with a collected key on this API)

KYB (from sandbox to live)
  kyb status                  The KYB case: status, what is still owed and by whom (exit 12 if you owe something)
  kyb ubo add                 --name --email --role owner|control_person[,…] [--percent 25..100]
  kyb ubo link <ubo_id>       Email that person their own verification link (never shown here)
  kyb submit                  Submit the case to Netaro (refused, naming who owes what, until people are done)

Money
  plan                        Your AgentPlan
  balances                    Every balance
  payees                      Your payees
  payees add                  --name --type bank_account|wallet|php_bank|aed_bank|sgd_bank and its fields:
                              --routing-number --account-number --account-type --address --network
                              --bank-code --iban
  quote php <amount> [--lock] A PHP quote; the rate locks for 10 minutes (--lock shows the lock clock)
  convert <amount> <from> <to>
  pay                         --payee pye_… --amount 125.00 --currency USD --rail ach [--description] [--dry-run]
  payout                      --payee pye_… (--quote qt_… | --amount 1000.00 --currency AED [--source USDC]) [--dry-run]
  escalate <held-id>          Ask a person for what a held payment or payout needs [--message]
  policies                    The business payment policies, each read back as a sentence
  policies propose "<text>"   Propose a policy in words [--untrusted]; submits when nothing is unclear,
                              and a signer approves it with a passkey
  policies answer <pdr_…> q1=c1 …   Answer a draft's questions and submit [--drop-unresolved]
  plans draft "<text>"        Draft a plan change from words: a draft, never a plan [--simulate]
  plans simulate <pld_…>      Run sample payments through a draft; nothing moves
  plans propose --from-draft <pld_…>   Propose it; a person approves it with a passkey
  sandbox deposit <amount>    Sandbox only: simulated money in [--currency USD]

Following up
  get <id>                    Any object by ID (pay_, po_, apr_, esc_, qt_, cmp_, plan_, agt_)
  wait <id>                   Poll to a final state, showing lock and plan_change_delay countdowns
                              [--timeout seconds, default 600]
  activity [--verify]         Your activity log, or verify its hash chain
  requests <idempotency-key>  What happened to a write (use this after a timeout; never retry blindly)

People (a signer of the business; netaro signin first)
  signin                      --email you@company: emails a sign-in link; paste it (or --link) to start a session
  agents list                 Every agent of the business: stage, AgentPlan, USD balance, freeze
  agents invite               --name --purpose: add an agent; a signer approves with a passkey in the app
  agents invite <inv_id>      Once approved: the one-time invite token, shown once (24 hours)
  templates list              The business's plan templates
  templates create            --name --file template.json ({plan, policies, approvals}; plan without signed_by)
  templates apply <tpl_id>    --agent agt_…: start that agent's AgentPlan from the template (then sign it in the app)

Agents
  mcp                         The local MCP server on stdio: holds this machine's key, binds it at KYA
                              --toolsets operate,onboard,sandbox (default: onboard before this
                              machine has a key, operate after)

Options
  --json                      Print the API object unchanged (for agents and scripts)
  --profile sandbox|live      Which profile (default sandbox)
  --base <url>                The API (default https://api.netaro.xyz, or NETARO_BASE_URL)
  --idempotency-key <key>     Use this key for the write instead of a fresh one
  --yes                       Skip confirmations that change nothing irreversible
  -h, --help                  This help
  -v, --version               The version

Exit codes (a command can succeed while the money hasn't moved yet: read the code, not just 0/1)
  0   completed, cleared or delivered
  13  sent, waiting for the bank (in_flight): netaro wait <id>, never pay again
  14  failed, returned or declined: netaro get <id> says what happened
  10  held (a normal result: read the reason and the next command)
  11  pending_approval           12  kyb status: something is due from you
  1   error                      2   usage

Secrets (API key, claim token, the agent's private key) live in ${'${SECRETS}'} and are never printed.
Every write prints its idempotency key.`;

const WORDS: Record<string, string> = {
  pending_review: 'Pending KYA review',
  sandbox: 'Sandbox',
  live: 'Live',
  rejected: 'Rejected',
  frozen: 'Frozen',
  pending_approval: 'Waiting for approval',
  in_flight: 'In flight',
  pending_checks: 'Checks pending',
  ready_for_review: 'Ready for Netaro review',
  not_bound: 'Not bound',
};
const word = (s: unknown) =>
  WORDS[String(s)] ??
  String(s)
    .replace(/_/g, ' ')
    .replace(/^./, (c) => c.toUpperCase());
const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const tone = (s: string, text: string) => {
  if (!tty) return text;
  const c = /^(cleared|delivered|completed|approved|passed|active|sandbox)$/.test(s)
    ? 32
    : /^(held|declined|failed|returned|rejected|frozen)$/.test(s)
      ? 31
      : 33;
  return `\x1b[${c}m${text}\x1b[0m`;
};
const dim = (t: string) => (tty ? `\x1b[2m${t}\x1b[0m` : t);
const money = (m: Json | undefined) =>
  m && typeof m.value === 'number'
    ? `${(m.value / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ${m.currency}`
    : '—';
function kv(rows: [string, unknown][]) {
  const w = Math.max(...rows.map(([k]) => k.length));
  for (const [k, v] of rows)
    if (v !== undefined && v !== null && v !== '') console.log(`${k.padEnd(w)}  ${v}`);
}
function table(cols: string[], rows: string[][]) {
  if (!rows.length) return console.log(dim('(none)'));
  const w = cols.map((c, i) => Math.max(c.length, ...rows.map((r) => (r[i] ?? '').length)));
  console.log(cols.map((c, i) => c.padEnd(w[i]!)).join('  '));
  for (const r of rows) console.log(r.map((c, i) => (c ?? '').padEnd(w[i]!)).join('  '));
}
const toMinor = (s: string, flag = 'amount') => {
  if (!/^\d+(\.\d{1,2})?$/.test(s))
    throw new Usage(`--${flag} is a decimal like 125.00 (it is sent as integer minor units).`);
  return Math.round(Number(s) * 100);
};

class Usage extends Error {}

/** The CLI command that matches an API next_action. */
function nextCommand(next: Json | undefined, body: Json): string | null {
  if (!next) return null;
  const last = String(next.path).split('/').filter(Boolean).pop() ?? '';
  switch (next.type) {
    case 'get_signup':
      return 'netaro kya status';
    case 'kya_recheck':
      return 'netaro kya recheck';
    case 'get_me':
    case 'get_plan':
      return 'netaro plan';
    case 'list_balances':
      return 'netaro balances';
    case 'list_payees':
      return 'netaro payees';
    case 'add_payee':
      return 'netaro payees add --name … --type …';
    case 'create_quote':
      return 'netaro quote php <amount> --lock';
    case 'request_escalation':
      return `netaro escalate ${body.id ?? '<held-id>'} --message "…"`;
    case 'get_request':
      return `netaro requests ${decodeURIComponent(last)}`;
    case 'list_activity':
      return 'netaro activity';
    case 'signup':
      return 'netaro signup';
    case 'request_access':
      return 'netaro request-access';
    case 'get_access_request':
      return 'netaro access-status';
    case 'get_business':
    case 'kyb_requirements':
      return 'netaro kyb status';
    case 'add_ubo':
      return 'netaro kyb ubo add --name … --email … --role …';
    case 'send_ubo_link':
      return `netaro kyb ubo link ${String(next.path).split('/')[4] ?? '<ubo_id>'}`;
    case 'submit_kyb':
      return 'netaro kyb submit';
    case 'get_business_policies':
      return 'netaro policies';
    default:
      return last.includes('_') ? `netaro get ${last}` : null;
  }
}

/** Commands that never use the active agent's API key (sign-up, profiles, the person's session). */
const NO_AGENT_KEY = new Set([
  'request-access',
  'access-status',
  'signup',
  'kya',
  'key',
  'profiles',
  'use',
  'signin',
  'agents',
  'templates',
  'mcp',
  'link',
]);

interface Ctx {
  api: Client;
  profile: Profile;
  json: boolean;
  flags: Json;
  interactive: boolean;
}

/** Print a reply and return the exit code. Held and pending_approval are results, not errors. */
function show(ctx: Ctx, r: Reply, render?: (b: Json) => void): number {
  const b = r.body;
  // netaro requests: a completed request can describe a transfer that hasn't settled yet.
  const result =
    b.object === 'request' && ['payment', 'payout'].includes(String(b.response?.object))
      ? (b.response as Json)
      : b;
  const transfer = result.object === 'payment' || result.object === 'payout';
  const unsuccessful = transfer && ['failed', 'returned', 'declined'].includes(result.status);
  if (ctx.json) console.log(JSON.stringify(b, null, 2));
  if (r.status >= 400) {
    const e = (b.error ?? {}) as Json;
    if (!ctx.json) {
      console.error(`${tone('failed', 'Error')} ${e.code}: ${e.message}`);
      console.error(`  docs: ${e.doc_url}`);
      const n = nextCommand(e.next_action, b);
      if (n) console.error(`  next: ${n}`);
      if (r.idempotencyKey) console.error(dim(`  idempotency key: ${r.idempotencyKey}`));
    }
    return EXIT.error;
  }
  if (!ctx.json) {
    (render ?? renderObject)(b);
    if (result !== b)
      console.log(`\ntransfer  ${result.id} ${tone(String(result.status), word(result.status))}`);
    if (result.status === 'held' && result.held_reason) {
      const h = result.held_reason as Json;
      console.log(`\n${tone('held', 'Held')} ${h.code} (source ${h.source}): ${h.message}`);
      console.log('  No money moved. A hold is a normal result.');
      console.log(`  docs: ${h.doc_url}`);
    }
    let n: string | null;
    if (transfer && result.status === 'in_flight') {
      console.log(
        `\nSent, waiting for the bank${result.confirmation === 'awaiting_partner' ? " (our partner bank's reply hasn't arrived)" : ''}. Not paid yet: don't mark it paid, and never pay it again.`,
      );
      n = `netaro wait ${result.id}`;
    } else if (unsuccessful) {
      console.log(
        `\n${tone('failed', word(result.status))}: ${result.status === 'returned' ? 'the money came back to your balance' : 'no money left your balance'}. Not paid.`,
      );
      n = `netaro get ${result.id}`;
    } else n = nextCommand(result.next_action, result);
    if (n) console.log(`\nnext: ${n}`);
    if (r.idempotencyKey) console.log(dim(`idempotency key: ${r.idempotencyKey}`));
  }
  if (result.status === 'held') return EXIT.held;
  if (result.status === 'pending_approval') return EXIT.pending_approval;
  if (transfer && result.status === 'in_flight') return EXIT.in_flight;
  if (unsuccessful) return EXIT.unsuccessful;
  return EXIT.ok;
}

function renderObject(b: Json) {
  if (b.object === 'list') {
    const d = b.data as Json[];
    if (d[0]?.object === 'payee')
      return table(
        ['ID', 'NAME', 'TYPE', 'CATEGORY', 'IN PLAN'],
        d.map((p) => [p.id, p.name, p.destination?.type, p.category, p.in_plan ? 'yes' : 'no']),
      );
    if (d[0]?.balance)
      return table(
        ['CURRENCY', 'BALANCE', 'ID'],
        d.map((x) => [x.currency, money(x.balance), x.id]),
      );
    if (d[0]?.object === 'activity')
      return table(
        ['WHEN', 'TYPE', 'OUTCOME', 'SUMMARY'],
        d.map((x) => [x.created_at, x.type, x.outcome, x.summary]),
      );
    return table(
      ['ID', 'OBJECT', 'STATUS'],
      d.map((x) => [x.id, x.object, x.status ?? '']),
    );
  }
  const rows: [string, unknown][] = [];
  rows.push(['object', b.object]);
  if (b.id ?? b.agent_id) rows.push(['id', b.id ?? b.agent_id]);
  if (b.status) rows.push(['status', tone(String(b.status), word(b.status))]);
  if (b.amount) rows.push(['amount', money(b.amount)]);
  if (b.object === 'payout' && b.rate) rows.push([b.locked_until ? 'locked rate' : 'rate', b.rate]);
  if (b.object === 'payout' && b.locked_until) {
    const left = Math.round((Date.parse(String(b.locked_until)) - Date.now()) / 1000);
    rows.push(['locked until', `${b.locked_until}${left > 0 ? ` (${left}s left)` : ''}`]);
  }
  if (b.payee_id) rows.push(['payee', b.payee_id]);
  if (b.rail) rows.push(['rail', b.rail]);
  if (b.approval_id) rows.push(['approval', b.approval_id]);
  if (b.escalation_id) rows.push(['escalation', b.escalation_id]);
  if (b.progress) rows.push(['progress', (b.progress as Json).label]);
  if (b.kya) rows.push(['kya', tone(String((b.kya as Json).status), word((b.kya as Json).status))]);
  if (b.expires_at && b.object === 'quote') rows.push(['locked until', b.expires_at]);
  if (b.object === 'plan') {
    const p = b.plan as Json;
    const a = b.approvals as Json;
    rows.push(
      ['version', b.version],
      ['max per payment', money(p.max_per_payment)],
      ['max per day', money(p.max_per_day)],
      ['approve above', money(a.approve_above)],
      ['rails', (p.rails as string[]).join(', ')],
      ['currencies', (p.currencies as string[]).join(', ')],
      ['payout currencies', (p.payout_currencies as string[]).join(', ') || 'none'],
      ['payees', (p.payees as string[]).length],
      ['plan_change_delay', `${a.plan_change_delay} s`],
    );
    if (b.pending_change)
      rows.push([
        'pending change',
        `${(b.pending_change as Json).status}${(b.pending_change as Json).effective_at ? `, applies ${(b.pending_change as Json).effective_at}` : ''}`,
      ]);
  }
  if (b.rejection_reason) rows.push(['rejected', b.rejection_reason]);
  kv(rows);
}

function renderKya(b: Json) {
  const k = (b.kya ?? b) as Json;
  kv([
    ['agent', b.agent_id],
    ['sign-up', word(b.status ?? b.sign_up_status)],
    ['kya', tone(String(k.status), word(k.status))],
    ['flags', (k.flags as string[]).join(', ') || 'none'],
  ]);
  console.log('');
  table(
    ['CHECK', 'STATUS', 'EVIDENCE'],
    (k.checks as Json[]).map((c) => [
      c.name,
      word(c.status),
      Object.entries(c.evidence ?? {})
        .filter(([, v]) => v !== null)
        .map(([key, v]) => `${key}=${typeof v === 'object' ? JSON.stringify(v) : v}`)
        .join(' ')
        .slice(0, 90),
    ]),
  );
}

// ---------------------------------------------------------------- commands

/** The sign-up the KYA commands act on: the pending application, else the active agent. */
const target = (ctx: Ctx) => {
  const t = signupTarget(ctx.profile, ctx.api.base);
  if (!t) throw new Usage('No sign-up on this machine for this profile. Run netaro signup first.');
  return t;
};
const claim = (ctx: Ctx) => {
  const t = target(ctx).claim_token;
  if (!t) throw new Usage('No sign-up on this machine for this profile. Run netaro signup first.');
  return t;
};
const agentId = (ctx: Ctx) => target(ctx).agent_id;
/** The active agent's key; run() has checked it answers as that agent (ensureConsistent). */
const key = (ctx: Ctx) => {
  const id = activeAgent(ctx.profile, ctx.api.base);
  const k = id ? secretFor(ctx.profile, ctx.api.base, id, 'api_key') : null;
  if (!k)
    throw new Usage(
      pendingApplication(ctx.profile, ctx.api.base)
        ? 'No active agent with a key here yet. Once Netaro approves the sign-up, run netaro key collect.'
        : 'No API key yet. Once Netaro approves the sign-up, run netaro key collect.',
    );
  return k;
};

async function ask(ctx: Ctx, flag: string, question: string, def?: string) {
  const v = ctx.flags[flag] as string | undefined;
  if (v) return v;
  if (!ctx.interactive) {
    if (def !== undefined) return def;
    throw new Usage(`--${flag} is required (no terminal to ask on).`);
  }
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const a = (await rl.question(`${question}${def ? ` [${def}]` : ''}: `)).trim();
  rl.close();
  return a || def || '';
}

export async function proveWithLocalKey(api: Client, profile: Profile, id: string, token: string) {
  const pem = secretFor(profile, api.base, id, 'agent_private_key');
  const s = await api.call('GET', `/v1/signups/${id}`, { token });
  const challenge = s.body.kya_challenge as string | null;
  if (!pem || !challenge) return s;
  return proveChallenge(api, id, token, challenge, pem);
}

/** Sign kya_challenge with a key held in memory (a new key is stored only once this succeeds). */
export function proveChallenge(
  api: Client,
  id: string,
  token: string,
  challenge: string,
  pem: string,
) {
  const signature = sign(null, Buffer.from(challenge, 'utf8'), createPrivateKey(pem)).toString(
    'base64',
  );
  return api.call('POST', `/v1/signups/${id}/prove`, { token, body: { signature } });
}

export function newAgentKey() {
  const pair = generateKeyPairSync('ed25519');
  return {
    publicKey: Buffer.from(pair.publicKey.export({ format: 'jwk' }).x!, 'base64url').toString(
      'base64',
    ),
    privatePem: pair.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
  };
}

/** A catalogue question as the API sends it (GET /v1/signup/questions, next_question). */
interface Q {
  field: string;
  prompt: string;
  why: string;
  type: 'email' | 'text' | 'single' | 'multi' | 'band';
  options: { value: string; label: string }[] | null;
  prefill: Record<string, string> | null;
}

/** One question on the terminal: numbered options, prefill as the default, b for back. */
async function askQuestion(q: Q, errors: string[]): Promise<string | string[] | 'BACK'> {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    for (const e of errors) console.log(`  ! ${e}`);
    console.log(`\n${q.prompt}`);
    console.log(dim(`  ${q.why}`));
    q.options?.forEach((o, n) => console.log(`  ${n + 1}) ${o.label} ${dim(`(${o.value})`)}`));
    const def = q.prefill?.[q.field];
    const hint = q.type === 'multi' ? ' (numbers or values, comma-separated)' : '';
    const a = (await rl.question(`> ${hint}${def ? ` [${def}]` : ''} (b: back) `)).trim();
    if (a === 'b') return 'BACK';
    const pick = (x: string) => {
      const n = Number(x);
      return q.options && Number.isInteger(n) && n >= 1 && n <= q.options.length
        ? q.options[n - 1]!.value
        : x;
    };
    if (q.type === 'multi')
      return a
        .split(',')
        .map((x) => pick(x.trim()))
        .filter(Boolean);
    return q.options ? pick(a) : a || def || '';
  } finally {
    rl.close();
  }
}

/**
 * netaro signup (guided, 1 Dec). Answers come from flags (each catalogue field as --field-name;
 * lists comma-separated) and --answers file.json; on a terminal the rest are asked one question
 * at a time, as the API's next_question says, with Back and a summary before anything is created.
 * Without a terminal a missing answer is a usage error naming its flag. Every call before the
 * last is a dry run: nothing is created until the person confirms.
 */
async function signup(ctx: Ctx) {
  ensureStore();
  const answers: Json = {};
  if (ctx.flags.answers) {
    const { readFileSync } = await import('node:fs');
    Object.assign(answers, JSON.parse(readFileSync(String(ctx.flags.answers), 'utf8')) as Json);
  }
  const cat = await ctx.api.call('GET', '/v1/signup/questions', {});
  const questions = (cat.body.questions ?? []) as Q[];
  for (const q of questions) {
    const v = ctx.flags[q.field.replace(/_/g, '-')] as string | undefined;
    if (v !== undefined)
      answers[q.field] = q.type === 'multi' ? v.split(',').map((x) => x.trim()) : v;
  }
  answers.source ??= (ctx.flags.source as string | undefined) ?? 'netaro cli';
  // Early access: the request made from this machine (or --access-request) carries the answers.
  const acr = (ctx.flags['access-request'] as string | undefined) ?? pendingAccess(ctx)?.id;
  if (acr && !answers.invite_token) answers.access_request ??= acr;
  if (!ctx.interactive) {
    answers.built_with ??= 'netaro CLI';
    answers.acts_for ??= 'owner_company';
  }
  const asked: string[] = [];
  let body: Json = answers;
  if (ctx.interactive) {
    console.log(
      dim(
        'Netaro\'s sign-up questions speak to the agent ("Your name" is the agent\'s name). Answer them for it.',
      ),
    );
  }
  for (;;) {
    const dry = await ctx.api.call('POST', '/v1/signup', { body: { ...answers, dry_run: true } });
    if (dry.status >= 400) return show(ctx, dry);
    const r = dry.body;
    if (!r.complete) {
      const q = r.next_question as Q | null;
      const errs = (r.errors as { field: string; message: string }[]).map(
        (e) => `${e.field}: ${e.message}`,
      );
      if (!ctx.interactive || !q) {
        if (ctx.json) return show(ctx, dry);
        for (const e of errs) console.error(e);
        if (q)
          console.error(
            `${q.prompt}: send --${q.field.replace(/_/g, '-')} (${String(r.remaining)} left).`,
          );
        return EXIT.usage;
      }
      const a = await askQuestion(q, errs);
      if (a === 'BACK') {
        const last = asked.pop();
        if (last) delete answers[last];
        continue;
      }
      answers[q.field] = a;
      if (!asked.includes(q.field)) asked.push(q.field);
      continue;
    }
    if (ctx.interactive) {
      console.log('\nAbout to sign up with:');
      kv(
        (r.summary as { prompt: string; answer: unknown }[]).map((x) => [
          x.prompt,
          Array.isArray(x.answer) ? x.answer.join(', ') : x.answer,
        ]),
      );
      if (r.live_access) console.log(`\n${String(r.live_access)}`);
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      const ok = (await rl.question('\nSubmit? (y: yes, b: back) ')).trim();
      rl.close();
      if (ok === 'b') {
        const last = asked.pop();
        if (last) delete answers[last];
        continue;
      }
      if (ok !== 'y') return (console.log('Nothing was sent.'), EXIT.ok);
    }
    body = answers;
    break;
  }
  // The agent's key is made here; only the public half leaves this machine. It is kept only once
  // its proof succeeds, as a pending application: the active agent stays active until this one's
  // key is collected and confirmed (netaro key collect).
  const k = newAgentKey();
  const r = await ctx.api.call('POST', '/v1/signup', {
    body: { ...body, agent_public_key: k.publicKey },
    ...(ctx.flags['idempotency-key']
      ? { idempotencyKey: ctx.flags['idempotency-key'] as string }
      : {}),
  });
  if (r.status !== 201) return show(ctx, r);
  const newId = r.body.agent_id as string;
  const claimToken = r.body.claim_token as string;
  const challenge = r.body.kya_challenge as string | null;
  const proved = challenge
    ? await proveChallenge(ctx.api, newId, claimToken, challenge, k.privatePem)
    : await ctx.api.call('GET', `/v1/signups/${newId}`, { token: claimToken });
  if (proved.status >= 400) {
    // The key didn't prove: it isn't kept. The sign-up is still readable with its claim token.
    savePendingClaim(ctx.profile, ctx.api.base, newId, claimToken);
    return show(ctx, proved);
  }
  savePendingApplication(ctx.profile, ctx.api.base, newId, k.privatePem, claimToken);
  // Where the owner signs in: the service says (owner_app_url, v31); older services, this API's /app.
  const ownerAppUrl = String(r.body.owner_app_url ?? new URL('/app', ctx.api.base).href);
  const out = { ...proved.body, owner_app_url: ownerAppUrl, claim_token: null };
  if (ctx.json) return show(ctx, { ...proved, body: out });
  renderKya(out);
  console.log(
    `\nThe claim token and the agent's private key are stored in ${secretBackend()}; neither is printed.`,
  );
  console.log('\nAsk your owner to:');
  console.log('  1. Confirm their email (Netaro sent a link).');
  console.log(`  2. Sign in at ${ownerAppUrl} and register a passkey.`);
  console.log(
    `  3. Publish the domain token: netaro kya domain-token shows the file and DNS record.`,
  );
  console.log('\nnext: netaro kya recheck (after the token is published), then netaro key collect');
  console.log(dim(`idempotency key: ${r.idempotencyKey}`));
  return EXIT.ok;
}

// ---------------------------------------------------------------- early access (22 Dec)

const accessSlot = (id: string) => `access-${id}`;
function pendingAccess(ctx: Ctx) {
  const p = readConfig()[ctx.profile]?.pending_access;
  return p && p.base_url.replace(/\/+$/, '') === ctx.api.base.replace(/\/+$/, '') ? p : null;
}
const ACCESS_WORDS: Record<string, string> = {
  awaiting_confirmation: 'Waiting for your person to confirm the email from Netaro.',
  confirmed: 'Your person confirmed. Netaro staff review it the same day.',
  approved: 'Approved. Sign up with netaro signup (it uses this request).',
  declined: 'Netaro declined it. Tell your person; they can reply to the email.',
  rejected_by_person: "Your person said they didn't ask for this. Don't ask again with this email.",
  used: 'Used for a sign-up. Each request works once.',
  expired: 'Expired. Check with your person, then netaro request-access again.',
};

const ACCESS_HELP = `netaro request-access: ask for early access for the company you work for. No key needed.

  --work-email <email>     Your person's work email; Netaro emails them to confirm
  --company <name>         The company you work for
  --website <url>          Its website
  --uses <a,b>             One or more of: pay_suppliers, pay_contractors, pay_logistics, hold,
                           convert, global_payouts, other
  --purpose <text>         Only with other: in a line, what you'll do
  --agent-name <name>      Your name
  --built-with <text>      What you're built with
  --acts-for <who>         owner_company (that company) or customers (you act for others)
  --own-words <text>       Why you're asking (300 characters at most); your person reads it

For example:
  netaro request-access --work-email dana@quillmere.example --company "Quillmere Supply Co" --website https://quillmere.example --uses pay_suppliers --agent-name quillmere-ap-agent --acts-for owner_company --own-words "I pay approved supplier invoices."

Then ask your person to open Netaro's email, and check with netaro access-status.`;

/** Staff can approve before the email is confirmed (22 Dec): then Netaro's own message says so. */
const accessWords = (b: Json) =>
  b.status === 'awaiting_confirmation' && b.decided_at
    ? String(b.message)
    : (ACCESS_WORDS[String(b.status)] ?? String(b.message ?? ''));

/** `netaro request-access`: asks for the company the agent works for. Nothing secret is printed. */
async function requestAccess(ctx: Ctx): Promise<number> {
  if (!ctx.interactive) {
    // Every missing answer at once: an agent without a terminal fixes the call in one go.
    const missing = ['work-email', 'company', 'website', 'uses', 'agent-name', 'own-words'].filter(
      (f) => !ctx.flags[f],
    );
    if (missing.length)
      throw new Usage(
        `Missing ${missing.map((f) => `--${f}`).join(', ')} (no terminal to ask on).\n\n${ACCESS_HELP}`,
      );
  }
  ensureStore();
  const uses = (
    await ask(
      ctx,
      'uses',
      'What the company will use Netaro for (comma-separated: pay_suppliers, pay_contractors, pay_logistics, hold, convert, global_payouts, other)',
      'pay_suppliers',
    )
  )
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean);
  const body: Json = {
    requested_by: 'agent',
    work_email: await ask(
      ctx,
      'work-email',
      "Your person's work email (Netaro asks them to confirm)",
    ),
    company: await ask(ctx, 'company', 'The company you work for'),
    website: await ask(ctx, 'website', 'Its website (https://…)'),
    uses,
    agent: {
      name: await ask(ctx, 'agent-name', "The agent's name"),
      built_with: await ask(ctx, 'built-with', 'What the agent is built with', 'netaro CLI'),
      acts_for: await ask(
        ctx,
        'acts-for',
        'Who it acts for (owner_company or customers)',
        'owner_company',
      ),
      own_words: await ask(
        ctx,
        'own-words',
        'In the agent’s own words, why it wants access (300 characters)',
      ),
    },
  };
  if (uses.includes('other'))
    body.purpose = await ask(ctx, 'purpose', 'In a line, what will you do?');
  const r = await ctx.api.call('POST', '/v1/access_requests', {
    body,
    headers: { 'netaro-client': 'cli' },
    ...(ctx.flags['idempotency-key']
      ? { idempotencyKey: ctx.flags['idempotency-key'] as string }
      : {}),
  });
  if (r.status !== 201) return show(ctx, r);
  const id = r.body.id as string;
  if (typeof r.body.poll_token === 'string')
    setSecret(accessSlot(id), 'access_poll_token', r.body.poll_token);
  writeProfile(ctx.profile, {
    pending_access: {
      id,
      base_url: ctx.api.base.replace(/\/+$/, ''),
      created_at: String(r.body.created_at),
    },
  });
  const out = { ...r.body, poll_token: null };
  if (ctx.json) return show(ctx, { ...r, body: out });
  kv([
    ['Access request', id],
    ['Status', r.body.status],
    ['Expires', r.body.expires_at],
  ]);
  console.log(`\n${accessWords(r.body)}`);
  console.log(`The poll token is stored in ${secretBackend()}; it is not printed.`);
  console.log(
    `\nNetaro sends the email to ${String(r.body.work_email)}. Ask your person to open it and choose "Yes, this is my agent". Never ask them for a code or a password.`,
  );
  console.log('next: netaro access-status (every few minutes is plenty)');
  console.log(dim(`idempotency key: ${r.idempotencyKey}`));
  return EXIT.ok;
}

/** `netaro access-status`: reads the request with the stored poll token. */
async function accessStatus(ctx: Ctx, idArg?: string): Promise<number> {
  const id = idArg ?? pendingAccess(ctx)?.id;
  if (!id) throw new Usage('No access request from this machine: run netaro request-access first.');
  const token = getSecret(accessSlot(id), 'access_poll_token');
  if (!token)
    throw new Usage(
      `No poll token for ${id} on this machine. Only the machine that asked can check it.`,
    );
  const r = await ctx.api.call('GET', `/v1/access_requests/${id}`, {
    headers: { 'netaro-poll-token': token },
  });
  if (r.status !== 200) return show(ctx, r);
  if (ctx.json) return show(ctx, r);
  kv([
    ['Access request', id],
    ['Status', r.body.status],
    ['Expires', r.body.expires_at],
    ...(r.body.decline_reason ? ([['Reason', r.body.decline_reason]] as [string, unknown][]) : []),
  ]);
  console.log(`\n${accessWords(r.body)}`);
  if (r.body.status === 'approved') console.log('next: netaro signup');
  else if (r.body.status === 'awaiting_confirmation' || r.body.status === 'confirmed')
    console.log('next: netaro access-status (every few minutes is plenty)');
  return EXIT.ok;
}

/**
 * `netaro link`: the agent side of agent link (L1), on the public REST API only. The person sees a
 * code and a URL; nothing secret is printed. The key is stored in the keychain once a signer
 * approves with a passkey and the key proof passes.
 */
async function linkCmd(ctx: Ctx, sub: string | undefined): Promise<number> {
  const f = ctx.flags;
  if (sub && sub !== 'collect')
    throw new Usage('netaro link --name … --purpose … | netaro link collect');
  if (!sub) {
    const name = await ask(ctx, 'name', 'What should the business call this agent?');
    const purpose = await ask(ctx, 'purpose', 'In a line, what will you do?');
    const actsFor = String(f['acts-for'] ?? 'owner_company');
    if (actsFor !== 'owner_company' && actsFor !== 'customers')
      throw new Usage('--acts-for owner_company|customers');
    ensureStore();
    const r = await startLink(
      ctx.api,
      ctx.profile,
      {
        name,
        purpose,
        acts_for: actsFor,
        plan_request: f['plan-request'] ? String(f['plan-request']) : null,
      },
      newAgentKey,
    );
    if (r.status !== 201) return show(ctx, r);
    if (ctx.json) console.log(JSON.stringify(r.body, null, 2));
    else {
      console.log(`Link code   ${r.body.link_code}`);
      console.log(`Enter it at ${r.body.verification_url}`);
      console.log(dim(`Expires ${r.body.expires_at} (10 minutes). Say to the person:`));
      console.log(`  ${linkScript(r.body.link_code, r.body.verification_url, name)}`);
      console.log(
        dim(
          'Waiting for a signer to approve with a passkey… (Ctrl-C keeps the link; netaro link collect resumes)',
        ),
      );
    }
  } else if (!pendingLink(ctx.profile, ctx.api.base)) {
    console.error(
      'No agent link was started here. Start one with netaro link --name … --purpose ….',
    );
    return EXIT.error;
  }
  const timeout = Number(f.timeout ?? 660);
  let lastStatus = '';
  const out = await collectLink(ctx.api, ctx.profile, {
    maxSeconds: timeout,
    onWait: (st) => {
      if (st !== lastStatus && !ctx.json) console.log(dim(`… ${word(st)}`));
      lastStatus = st;
    },
  });
  if (out.state === 'collected') {
    if (ctx.json) console.log(JSON.stringify(out.body, null, 2));
    else
      console.log(
        `Linked. ${out.agent_id} is now the active agent of the ${ctx.profile} profile; its key is in ${secretBackend()} (never printed).`,
      );
    return EXIT.ok;
  }
  if (out.state === 'ended')
    return show(ctx, { status: out.status, body: out.body, idempotencyKey: null });
  if (!ctx.json)
    console.log(
      `Still ${word(out.status)}. Run netaro link collect to keep waiting (the code expires at its expires_at).`,
    );
  else console.log(JSON.stringify(out.body, null, 2));
  return EXIT.pending_approval;
}

async function kyaCmd(ctx: Ctx, sub: string | undefined) {
  const id = agentId(ctx);
  const token = claim(ctx);
  switch (sub) {
    case 'status':
      return show(ctx, await ctx.api.call('GET', `/v1/signups/${id}`, { token }), renderKya);
    case 'prove':
      return show(ctx, await proveWithLocalKey(ctx.api, ctx.profile, id, token), renderKya);
    case 'recheck':
      return show(
        ctx,
        await ctx.api.call('POST', `/v1/signups/${id}/recheck`, { token }),
        renderKya,
      );
    case 'domain-token': {
      const r = await ctx.api.call('GET', `/v1/signups/${id}`, { token });
      if (r.status >= 400 || ctx.json) return show(ctx, r);
      const ev = ((r.body.kya.checks as Json[]).find((c) => c.name === 'website_domain_verified')
        ?.evidence ?? {}) as Json;
      if (!r.body.domain_token)
        return (console.log('No domain token: the review is decided.'), EXIT.ok);
      kv([
        ['domain', ev.domain],
        ['token', r.body.domain_token],
      ]);
      console.log(
        `\nPublish either one:\n  file  ${ev.file_url}\n        ${JSON.stringify({ tokens: [r.body.domain_token] })}\n  TXT   ${ev.txt_name}  "${r.body.domain_token}"\n\nnext: netaro kya recheck`,
      );
      return EXIT.ok;
    }
    default:
      throw new Usage('netaro kya status | prove | recheck | domain-token');
  }
}

const WHO_WORDS: Record<string, string> = {
  agent_or_applicant: 'You (the agent) or a person with access',
  applicant: 'The preparer: a person attests with a passkey',
  ubo_self: 'That person, on their own link',
  control_person: 'The control person',
  netaro: 'Netaro',
};
function renderKyb(b: Json) {
  if (b.status === 'waitlisted') {
    kv([
      ['business', b.id],
      ['status', 'waitlisted (US-registered businesses only at launch)'],
    ]);
    return;
  }
  const k = (b.kyb ?? {}) as Json;
  kv([
    ['business', b.id],
    ['kyb', tone(String(k.status), word(k.status))],
    ['risk tier', k.risk_tier],
    [
      'live',
      (b.live as Json)?.ready
        ? 'ready'
        : `missing ${((b.live as Json)?.missing as string[]).join(', ')}`,
    ],
  ]);
  const ubos = (b.ubos ?? []) as Json[];
  if (ubos.length) {
    console.log('');
    table(
      ['ubo', 'name', 'roles', 'owns', 'identity'],
      ubos.map((u) => [
        String(u.id),
        String(u.name),
        (u.roles as string[]).join(', '),
        `${u.ownership_percent}%`,
        tone(String((u.verification as Json).status), String((u.verification as Json).status)),
      ]),
    );
  }
  const r = (b.requirements ?? {}) as Record<string, Json[]>;
  const by: Record<string, string[]> = {};
  for (const g of ['past_due', 'errors', 'currently_due', 'pending_verification'])
    for (const i of r[g] ?? [])
      (by[String(i.who)] ??= []).push(
        `${i.field}${g === 'currently_due' ? '' : ` (${g.replace('_', ' ')})`}`,
      );
  console.log('\nWho owes what');
  if (!Object.keys(by).length) console.log('  nothing');
  for (const [who, fields] of Object.entries(by))
    console.log(`  ${WHO_WORDS[who] ?? who}: ${fields.join(', ')}`);
}

async function kybCmd(ctx: Ctx, sub: string | undefined, rest: string[]) {
  const token = key(ctx);
  switch (sub) {
    case 'status': {
      const r = await ctx.api.call('GET', '/v1/business', { token });
      const code = show(ctx, r, renderKyb);
      if (code !== EXIT.ok) return code;
      const due = (((r.body.requirements as Json | null)?.currently_due ?? []) as Json[]).filter(
        (i) => i.who === 'agent_or_applicant',
      );
      return due.length ? EXIT.kyb_due : EXIT.ok;
    }
    case 'ubo': {
      const [action, id] = rest;
      if (action === 'add') {
        const f = ctx.flags;
        if (!f.name || !f.email || !f.role)
          throw new Usage(
            'netaro kyb ubo add --name … --email … --role owner|control_person [--percent 60]',
          );
        const roles = String(f.role)
          .split(',')
          .map((x) => x.trim());
        return show(
          ctx,
          await ctx.api.call('POST', '/v1/business/ubos', {
            token,
            body: {
              name: f.name,
              email: f.email,
              roles,
              ...(f.percent !== undefined ? { ownership_percent: Number(f.percent) } : {}),
            },
            ...idem(ctx),
          }),
        );
      }
      if (action === 'link') {
        if (!id?.startsWith('ubo_')) throw new Usage('netaro kyb ubo link <ubo_id>');
        return show(
          ctx,
          await ctx.api.call('POST', `/v1/business/ubos/${id}/verification_link`, {
            token,
            ...idem(ctx),
          }),
        );
      }
      throw new Usage('netaro kyb ubo add | link <ubo_id>');
    }
    case 'submit':
      return show(
        ctx,
        await ctx.api.call('POST', '/v1/business/submit', { token, ...idem(ctx) }),
        renderKyb,
      );
    default:
      throw new Usage('netaro kyb status | ubo add | ubo link <ubo_id> | submit');
  }
}

async function getCmd(ctx: Ctx, id: string | undefined) {
  if (!id) throw new Usage('netaro get <id>');
  const prefix = id.split('_')[0];
  const paths: Record<string, string> = {
    pay: '/v1/payments/',
    po: '/v1/payouts/',
    apr: '/v1/approvals/',
    esc: '/v1/escalations/',
    qt: '/v1/quotes/',
    cmp: '/v1/compliance/',
    plan: '/v1/plans/',
  };
  if (prefix === 'agt')
    return show(
      ctx,
      await ctx.api.call('GET', `/v1/signups/${id}`, { token: claim(ctx) }),
      renderKya,
    );
  if (!paths[prefix!])
    throw new Usage(
      `netaro get takes pay_, po_, apr_, esc_, qt_, cmp_, plan_ or agt_ IDs; ${id} isn't one.`,
    );
  return show(ctx, await ctx.api.call('GET', `${paths[prefix!]}${id}`, { token: key(ctx) }));
}

async function waitCmd(ctx: Ctx, id: string | undefined) {
  if (!id) throw new Usage('netaro wait <id>');
  const kinds: Record<string, WaitKind> = {
    pay: 'payment',
    po: 'payout',
    apr: 'approval',
    plan: 'plan_change',
    agt: 'kya',
  };
  const kind = kinds[id.split('_')[0]!];
  if (!kind) throw new Usage('netaro wait takes pay_, po_, apr_, plan_ or agt_ IDs.');
  const token = kind === 'kya' ? claim(ctx) : key(ctx);
  const deadline = Date.now() + Number(ctx.flags.timeout ?? 600) * 1000;
  for (;;) {
    const left = Math.max(1, Math.min(WAIT_MAX_SECONDS, Math.ceil((deadline - Date.now()) / 1000)));
    // The server's wait_for tool (MCP) does the bounded polling; this loops until the deadline.
    const res = await callRemote(ctx.api.base, kind === 'kya' ? null : token, 'wait_for', {
      kind,
      id,
      timeout_seconds: left,
      ...(kind === 'kya' && token ? { claim_token: token } : {}),
    });
    const body = replyOf(res);
    if (res.isError || body.error)
      return show(ctx, { status: Number(body.status ?? 400), body, idempotencyKey: null });
    const r = body as {
      state: string;
      final: boolean;
      message: string;
      time_left_seconds: number | null;
    } & Json;
    if (!ctx.json && process.stderr.isTTY)
      process.stderr.write(
        `\r${dim(`${word(r.state)}${r.time_left_seconds !== null ? ` · ${r.time_left_seconds}s left` : ''} · ${r.message}`)}\x1b[K`,
      );
    else if (!ctx.json)
      console.error(
        dim(
          `… ${word(r.state)}${r.time_left_seconds !== null ? ` · ${r.time_left_seconds}s left` : ''}`,
        ),
      );
    if (r.final || Date.now() >= deadline || r.message.startsWith('Held, and nothing')) {
      if (!ctx.json && process.stderr.isTTY) process.stderr.write('\n');
      const obj = (r as Json)[
        kind === 'plan_change' ? 'plan' : kind === 'kya' ? 'signup' : kind
      ] as Json;
      if (!r.final && !ctx.json)
        console.log(`Still ${word(r.state)} after the timeout. ${r.message}`);
      return show(
        ctx,
        { status: 200, body: obj, idempotencyKey: null },
        kind === 'kya' ? renderKya : undefined,
      );
    }
  }
}

async function payeesAdd(ctx: Ctx) {
  const f = ctx.flags;
  const type = String(f.type ?? '');
  const dest: Json = { type };
  if (type === 'bank_account')
    Object.assign(dest, {
      routing_number: f['routing-number'],
      account_number: f['account-number'],
      account_type: f['account-type'] ?? 'checking',
    });
  else if (type === 'wallet') Object.assign(dest, { address: f.address, network: f.network });
  else if (type === 'php_bank' || type === 'sgd_bank')
    Object.assign(dest, { bank_code: f['bank-code'], account_number: f['account-number'] });
  else if (type === 'aed_bank') Object.assign(dest, { iban: f.iban });
  else throw new Usage('--type is bank_account, wallet, php_bank, aed_bank or sgd_bank.');
  if (!f.name) throw new Usage('--name is required.');
  return show(
    ctx,
    await ctx.api.call('POST', '/v1/payees', {
      token: key(ctx),
      body: { name: f.name, destination: dest },
      ...idem(ctx),
    }),
  );
}
// ---------------------------------------------------------------- people (multi-agent track)

const session = (ctx: Ctx) => {
  const s = getSecret(ctx.profile, 'person_session');
  if (!s) throw new Usage('Sign in first: netaro signin --email you@company');
  return s;
};

/** netaro signin: the magic link, exchanged for a person session kept with the other secrets. */
async function signinCmd(ctx: Ctx) {
  let link = ctx.flags.link as string | undefined;
  if (!link) {
    const email = await ask(ctx, 'email', 'Your work email (the one you approve with)');
    const r = await ctx.api.call('POST', '/v1/people/sign_in', { body: { email }, ...idem(ctx) });
    if (r.status >= 400) return show(ctx, r);
    if (!ctx.interactive)
      throw new Usage(
        'A sign-in link is on its way. Run netaro signin --link "<the link from the email>".',
      );
    link = await ask(ctx, 'link', 'Paste the sign-in link from the email');
  }
  const token = link.includes('token=') ? new URL(link).searchParams.get('token') : link.trim();
  const r = await ctx.api.call('POST', '/v1/people/sessions', { body: { token }, ...idem(ctx) });
  if (r.status >= 400) return show(ctx, r);
  if (!r.setCookie) throw new Error('The sign-in did not return a session.');
  setSecret(ctx.profile, 'person_session', r.setCookie);
  if (ctx.json) console.log(JSON.stringify(r.body, null, 2));
  else
    console.log(
      `Signed in as ${r.body.signer?.email ?? 'a signer'} (the session is kept with your secrets, never printed).`,
    );
  return EXIT.ok;
}

async function agentsCmd(ctx: Ctx, sub?: string, arg?: string) {
  const cookie = session(ctx);
  if (sub === 'list') {
    return show(ctx, await ctx.api.call('GET', '/v1/business/agents', { cookie }), (b) =>
      table(
        ['ID', 'NAME', 'STAGE', 'AGENTPLAN', 'USD', 'FROZEN'],
        (b.data as Json[]).map((g) => [
          g.id,
          g.name + (g.first_agent ? ' (first)' : ''),
          word(g.status),
          g.plan ? `v${g.plan.version}${g.plan.signed ? ' signed' : ' test'}` : '—',
          money((g.balances as Json[]).find((x) => x.currency === 'USD')?.balance),
          g.frozen ? 'yes' : 'no',
        ]),
      ),
    );
  }
  if (sub === 'invite' && arg) {
    const r = await ctx.api.call('POST', `/v1/business/agent_invites/${arg}/token`, {
      cookie,
      ...idem(ctx),
    });
    return show(ctx, r, (b) => {
      kv([
        ['invite', b.id],
        ['agent', b.name],
        ['token', b.token],
        ['expires', b.expires_at],
      ]);
      console.log(
        '\nShown once. Give the agent the token; it signs up with POST /v1/signup (invite_token),',
      );
      console.log('without owner_email, company or website, and proves its own Ed25519 key.');
    });
  }
  if (sub === 'invite') {
    const name = await ask(ctx, 'name', "The new agent's name");
    const purpose = await ask(ctx, 'purpose', 'What it will do with money');
    const r = await ctx.api.call('POST', '/v1/business/agent_invites', {
      cookie,
      body: { name, purpose },
      ...idem(ctx),
    });
    return show(ctx, r, (b) => {
      kv([
        ['invite', b.id],
        ['agent', b.name],
        ['status', word(b.status)],
        ['approval', b.approval_id],
      ]);
      console.log(
        `\nApprove it with your passkey: ${ctx.api.base}/app#/approvals/${b.approval_id}`,
      );
      console.log(`next: netaro agents invite ${b.id}`);
    });
  }
  throw new Usage('netaro agents list | agents invite --name --purpose | agents invite <inv_id>');
}

async function templatesCmd(ctx: Ctx, sub?: string, arg?: string) {
  const cookie = session(ctx);
  if (sub === 'list') {
    return show(ctx, await ctx.api.call('GET', '/v1/plan_templates', { cookie }), (b) =>
      table(
        ['ID', 'NAME', 'VERSION', 'MAX PER DAY', 'MAX PER PAYMENT'],
        (b.data as Json[]).map((x) => [
          x.id,
          x.name,
          `v${x.version}`,
          money(x.plan.max_per_day),
          money(x.plan.max_per_payment),
        ]),
      ),
    );
  }
  if (sub === 'create') {
    const name = await ask(ctx, 'name', 'Template name');
    const file = ctx.flags.file as string | undefined;
    if (!file) throw new Usage('netaro templates create --name … --file template.json');
    const { readFileSync } = await import('node:fs');
    const body = JSON.parse(readFileSync(file, 'utf8')) as Json;
    return show(
      ctx,
      await ctx.api.call('POST', '/v1/plan_templates', {
        cookie,
        body: { ...body, name },
        ...idem(ctx),
      }),
    );
  }
  if (sub === 'apply' && arg) {
    const agent = ctx.flags.agent as string | undefined;
    if (!agent) throw new Usage('netaro templates apply <tpl_id> --agent agt_…');
    const ws = await ctx.api.call('GET', '/v1/workspace', { cookie, agent });
    if (ws.status >= 400) return show(ctx, ws);
    const plan = ws.body.plan as Json | null;
    if (!plan) throw new Usage(`${agent} has no AgentPlan yet.`);
    const r = await ctx.api.call('POST', `/v1/plans/${plan.id}/changes`, {
      cookie,
      agent,
      body: { from_template: arg },
      ...idem(ctx),
    });
    return show(ctx, r, (b) => {
      kv([
        ['plan', b.plan_id],
        ['version', b.version],
        ['change', `${b.kind}, ${word(b.status)}`],
        ['effective', b.effective_at],
      ]);
      console.log(`\nThen sign it in the app: ${ctx.api.base}/app#/agents/${agent}`);
    });
  }
  throw new Usage(
    'netaro templates list | templates create --name --file | templates apply <tpl_id> --agent agt_…',
  );
}

/** v33: the business payment policies; propose in words; answer a draft's questions. */
/** L3: the Plan builder from the terminal. A draft is never a plan; proposing takes a person's passkey. */
async function plansCmd(ctx: Ctx, sub: string | undefined, rest: string[]): Promise<number> {
  const token = key(ctx);
  const renderDraft = (d: Json) => {
    console.log(`${d.label}  ${d.id}  ${word(d.status)}  (expires ${d.expires_at})`);
    for (const l of d.readback as Json[]) console.log(`  ${l.sentence}`);
    for (const q of d.questions as Json[]) console.log(`  question  "${q.phrase}": ${q.question}`);
    for (const u of d.unparsed as Json[])
      console.log(`  not in the plan  "${u.phrase}": ${u.reason}`);
    for (const n of d.policy_notes as Json[]) console.log(`  business policy  ${n.message}`);
  };
  const renderSim = (b: Json) => {
    console.log(`${b.label}: ${(b.summary as Json).sentence}`);
    for (const p of b.payments as Json[]) {
      const amt = p.amount as Json;
      console.log(
        `  ${String(p.n).padStart(2)}  ${(p.payee as Json).name}  ${money(amt)}  ${word(p.result)}${p.code ? `  ${p.code}` : ''}`,
      );
    }
  };
  const simulate = async (id: string) =>
    show(
      ctx,
      await ctx.api.call('POST', `/v1/plan_drafts/${id}/simulate`, {
        token,
        body: {},
        ...idem(ctx),
      }),
      renderSim,
    );
  if (sub === 'draft') {
    if (!rest[0])
      throw new Usage('netaro plans draft "Pay carriers in the UAE in AED" [--simulate]');
    const d = await ctx.api.call('POST', '/v1/plan_drafts', {
      token,
      body: { text: rest.join(' ') },
      ...idem(ctx),
    });
    const code = show(ctx, d, (b) => {
      renderDraft(b);
      console.log(
        `\nnext: netaro plans simulate ${b.id} · netaro plans propose --from-draft ${b.id}`,
      );
    });
    if (d.status >= 400 || !ctx.flags.simulate) return code;
    return simulate(String(d.body.id));
  }
  if (sub === 'simulate') {
    if (!rest[0]) throw new Usage('netaro plans simulate <pld_…>');
    return simulate(rest[0]);
  }
  if (sub === 'propose') {
    const id = ctx.flags['from-draft'];
    if (typeof id !== 'string') throw new Usage('netaro plans propose --from-draft <pld_…>');
    // Proposed is a result: it waits for a person, so the exit code says pending approval.
    const pr = await ctx.api.call('POST', `/v1/plan_drafts/${id}/propose`, {
      token,
      body: {},
      ...idem(ctx),
    });
    const shown = show(ctx, pr, (b) => {
      renderDraft(b.draft as Json);
      console.log(
        `\nProposed: approval ${(b.approval as Json).id} waits for a signer's passkey. Nothing changes until then.`,
      );
    });
    return pr.status < 400 ? EXIT.pending_approval : shown;
  }
  throw new Usage(
    'netaro plans draft "<text>" | plans simulate <pld_…> | plans propose --from-draft <pld_…>',
  );
}

async function policiesCmd(ctx: Ctx, sub: string | undefined, rest: string[]): Promise<number> {
  const token = key(ctx);
  const renderDraft = (d: Json) => {
    console.log(`draft  ${d.id}  ${word(d.status)}`);
    for (const r of d.rules as Json[]) console.log(`  rule  ${r.readback}`);
    for (const q of d.questions as Json[]) {
      console.log(`  question ${q.id}  ${q.question}`);
      for (const c of q.choices as Json[]) console.log(`    ${q.id}=${c.id}  ${c.label}`);
    }
    for (const u of d.unparsed as Json[]) console.log(`  not a rule  "${u.phrase}": ${u.reason}`);
    for (const c of (d.conflicts ?? []) as Json[]) console.log(`  note  ${c.message}`);
    if ((d.questions as Json[]).length || (d.unparsed as Json[]).length)
      console.log(`\nnext: netaro policies answer ${d.id} q1=c1 [--drop-unresolved]`);
  };
  const submitIfClear = async (d: Reply, drop: boolean) => {
    if (d.status >= 400) return show(ctx, d);
    const b = d.body;
    if (
      b.status !== 'draft' ||
      (!drop && ((b.questions as Json[]).length || (b.unparsed as Json[]).length))
    )
      return show(ctx, d, renderDraft);
    const s = await ctx.api.call('POST', `/v1/business/policy_drafts/${b.id}/submit`, {
      token,
      body: drop ? { drop_unresolved: true } : {},
    });
    return show(ctx, s, (x) => {
      renderDraft(x.draft as Json);
      console.log(
        `\nSubmitted: approval ${(x.approval as Json).id} waits for a signer's passkey. Nothing changes until then.`,
      );
    });
  };
  if (!sub) {
    return show(ctx, await ctx.api.call('GET', '/v1/business/payment_policies', { token }), (b) => {
      const rules = b.rules as Json[];
      if (!rules.length) console.log('No business payment policies yet.');
      for (const r of rules) console.log(`${r.id}  ${r.readback}`);
      if (b.pending)
        console.log(`\nA loosening takes effect at ${(b.pending as Json).effective_at}.`);
    });
  }
  if (sub === 'propose') {
    if (!rest[0])
      throw new Usage('netaro policies propose "No supplier payment over $4,000" [--untrusted]');
    const d = await ctx.api.call('POST', '/v1/business/policy_drafts', {
      token,
      body: {
        text: rest.join(' '),
        ...(ctx.flags.untrusted ? { context: { untrusted_input: true } } : {}),
      },
      ...idem(ctx),
    });
    return submitIfClear(d, false);
  }
  if (sub === 'answer') {
    const [id, ...pairs] = rest;
    if (!id) throw new Usage('netaro policies answer <pdr_…> q1=c1 … [--drop-unresolved]');
    const answers = Object.fromEntries(pairs.map((p) => p.split('=') as [string, string]));
    const d = await ctx.api.call('PATCH', `/v1/business/policy_drafts/${id}`, {
      token,
      body: pairs.length ? { answers } : {},
    });
    return submitIfClear(d, Boolean(ctx.flags['drop-unresolved']));
  }
  throw new Usage('netaro policies [propose "<text>" | answer <pdr_…> q1=c1 …]');
}

const idem = (ctx: Ctx) =>
  ctx.flags['idempotency-key'] ? { idempotencyKey: String(ctx.flags['idempotency-key']) } : {};

export async function run(argv: string[]): Promise<number> {
  const { values: flags, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: false,
    options: {
      profile: { type: 'string' },
      base: { type: 'string' },
      'idempotency-key': { type: 'string' },
      'from-draft': { type: 'string' },
      'owner-email': { type: 'string' },
      answers: { type: 'string' },
      'registered-country': { type: 'string' },
      'registered-country-code': { type: 'string' },
      uses: { type: 'string' },
      'payout-currencies-interest': { type: 'string' },
      'expected-monthly-volume': { type: 'string' },
      company: { type: 'string' },
      website: { type: 'string' },
      'agent-name': { type: 'string' },
      'built-with': { type: 'string' },
      purpose: { type: 'string' },
      'acts-for': { type: 'string' },
      'work-email': { type: 'string' },
      'own-words': { type: 'string' },
      'access-request': { type: 'string' },
      'plan-request': { type: 'string' },
      source: { type: 'string' },
      payee: { type: 'string' },
      amount: { type: 'string' },
      currency: { type: 'string' },
      rail: { type: 'string' },
      description: { type: 'string' },
      quote: { type: 'string' },
      message: { type: 'string' },
      timeout: { type: 'string' },
      name: { type: 'string' },
      type: { type: 'string' },
      'routing-number': { type: 'string' },
      'account-number': { type: 'string' },
      'account-type': { type: 'string' },
      address: { type: 'string' },
      network: { type: 'string' },
      'bank-code': { type: 'string' },
      iban: { type: 'string' },
      email: { type: 'string' },
      role: { type: 'string' },
      percent: { type: 'string' },
      json: { type: 'boolean' },
      version: { type: 'boolean', short: 'v' },
      help: { type: 'boolean', short: 'h' },
      yes: { type: 'boolean' },
      lock: { type: 'boolean' },
      verify: { type: 'boolean' },
      'dry-run': { type: 'boolean' },
      untrusted: { type: 'boolean' },
      'drop-unresolved': { type: 'boolean' },
      link: { type: 'string' },
      file: { type: 'string' },
      agent: { type: 'string' },
      toolsets: { type: 'string' },
    },
  });
  const [cmd, sub, ...rest] = positionals;
  const profile = (flags.profile as Profile | undefined) ?? 'sandbox';
  if (flags.version) {
    console.log(CLI_VERSION);
    return EXIT.ok;
  }
  if (flags.help && cmd === 'request-access') {
    console.log(ACCESS_HELP);
    return EXIT.ok;
  }
  if (flags.help || !cmd) {
    console.log(HELP.replace('${SECRETS}', secretBackend()));
    return cmd || flags.help ? EXIT.ok : EXIT.usage;
  }
  if (profile !== 'sandbox' && profile !== 'live') {
    console.error('--profile is sandbox or live.');
    return EXIT.usage;
  }
  const base = String(
    flags.base ??
      readConfig()[profile]?.base_url ??
      process.env.NETARO_BASE_URL ??
      (profile === 'live' ? '' : 'https://api.netaro.xyz'),
  );
  if (!base) {
    console.error(
      'Live needs KYB, KYC of the owners and a signed AgentPlan; it is not open yet. Use the sandbox profile.',
    );
    return EXIT.usage;
  }
  if (!/^https?:$/.test(URL.parse(base)?.protocol ?? '')) {
    console.error(`${base} isn't an address. Use one like https://api.netaro.xyz.`);
    return EXIT.usage;
  }
  // --base is remembered only while no agent is saved: a saved agent is never redirected to
  // another API (its profile is scoped by API base, C2). And only once it has answered as the
  // Netaro API, so a mistyped address doesn't stick.
  const saved = readConfig()[profile];
  const remember = flags.base && !saved?.agent_id && !saved?.pending;
  const ctx: Ctx = {
    api: client(base.replace(/\/$/, '')),
    profile,
    json: !!flags.json,
    flags: flags as Json,
    interactive: !!process.stdin.isTTY && !flags.json,
  };
  try {
    // Commands that act with the active agent's key first confirm the key is that agent's.
    if (!NO_AGENT_KEY.has(cmd)) await ensureConsistent(ctx.api, profile, ctx.api.base);
    switch (cmd) {
      case 'request-access':
        return await requestAccess(ctx);
      case 'access-status':
        return await accessStatus(ctx, sub);
      case 'signup':
        return await signup(ctx);
      case 'profiles': {
        const rows = listProfiles(profile);
        if (ctx.json)
          return (console.log(JSON.stringify({ object: 'list', data: rows }, null, 2)), EXIT.ok);
        if (!rows.length)
          return (console.log('No agents on this machine yet: netaro signup.'), EXIT.ok);
        table(
          ['AGENT', 'API', 'STATE', 'KEY'],
          rows.map((x) => [
            x.agent_id,
            x.base_url,
            x.active ? 'active' : x.pending ? 'sign-up in progress' : 'saved',
            x.has_key ? 'yes' : 'no',
          ]),
        );
        return EXIT.ok;
      }
      case 'use': {
        if (!sub) throw new Usage('netaro use <agt_…> (netaro profiles lists them)');
        useAgent(profile, ctx.api.base, sub);
        await ensureConsistent(ctx.api, profile, ctx.api.base);
        if (ctx.json)
          console.log(JSON.stringify({ object: 'profile', agent_id: sub, active: true }));
        else console.log(`${sub} is now the active agent of the ${profile} profile.`);
        return EXIT.ok;
      }
      case 'link':
        return await linkCmd(ctx, sub);
      case 'kyb':
        return await kybCmd(ctx, sub, rest);
      case 'kya':
        return await kyaCmd(ctx, sub);
      case 'key': {
        if (sub !== 'collect') throw new Usage('netaro key collect');
        const id = agentId(ctx);
        const r = await ctx.api.call('GET', `/v1/signups/${id}`, { token: claim(ctx) });
        const secret = r.body.api_key?.secret as string | undefined;
        // Stored in that agent's slot, confirmed with GET /v1/me, then made active (C2). A key
        // collected before an interruption is confirmed now.
        const stored = secretFor(ctx.profile, ctx.api.base, id, 'api_key');
        const activated =
          r.status < 400 &&
          (secret || (stored && pendingApplication(ctx.profile, ctx.api.base) === id))
            ? (await collectAndActivate(ctx.api, ctx.profile, ctx.api.base, id, secret ?? null))
                .activated
            : false;
        if (!ctx.json && activated)
          console.log(`${id} is now the active agent of the ${ctx.profile} profile.`);
        const safe = {
          ...r,
          body: { ...r.body, api_key: r.body.api_key ? { ...r.body.api_key, secret: null } : null },
        };
        if (!ctx.json && r.status < 400) {
          if (secret)
            console.log(
              `Collected key_test_…${r.body.api_key.last4}; stored in ${secretBackend()} (never printed).`,
            );
          else if (r.body.api_key)
            console.log(
              `The key was already collected (…${r.body.api_key.last4}). A lost key is reissued by a person in the approvals app.`,
            );
          else
            console.log(
              `Not yet: the sign-up is ${word(r.body.status)} (kya ${word(r.body.kya?.status)}).`,
            );
        }
        return show(ctx, safe, () => {});
      }
      case 'plan': {
        const me = await ctx.api.call('GET', '/v1/me', { token: key(ctx) });
        if (me.status >= 400 || !me.body.plan) return show(ctx, me);
        return show(ctx, { ...me, body: me.body.plan as Json });
      }
      case 'balances':
        return show(ctx, await ctx.api.call('GET', '/v1/balances', { token: key(ctx) }));
      case 'payees':
        if (sub === 'add') return await payeesAdd(ctx);
        return show(ctx, await ctx.api.call('GET', '/v1/payees', { token: key(ctx) }));
      case 'quote': {
        if (sub !== 'php' || !rest[0]) throw new Usage('netaro quote php <amount> [--lock]');
        const r = await ctx.api.call('POST', '/v1/quotes', {
          token: key(ctx),
          body: {
            source_currency: String(flags.source ?? 'USDC'),
            target_currency: 'PHP',
            amount: { value: toMinor(rest[0]), currency: 'PHP' },
          },
          ...idem(ctx),
        });
        if (!ctx.json && flags.lock && r.status < 400)
          console.log(
            `The rate is locked until ${r.body.expires_at} (10 minutes). Pay out with: netaro payout --payee pye_… --quote ${r.body.id}\n`,
          );
        return show(ctx, r);
      }
      case 'convert': {
        if (!sub || !rest[0] || !rest[1]) throw new Usage('netaro convert <amount> <from> <to>');
        return show(
          ctx,
          await ctx.api.call('POST', '/v1/conversions', {
            token: key(ctx),
            body: {
              amount: { value: toMinor(sub), currency: rest[0].toUpperCase() },
              to: rest[1].toUpperCase(),
            },
            ...idem(ctx),
          }),
        );
      }
      case 'pay': {
        if (!flags.payee || !flags.amount || !flags.rail)
          throw new Usage('netaro pay --payee pye_… --amount 125.00 --currency USD --rail ach');
        const value = toMinor(String(flags.amount));
        return show(
          ctx,
          await ctx.api.call('POST', '/v1/payments', {
            token: key(ctx),
            body: {
              payee_id: flags.payee,
              amount: { value, currency: String(flags.currency ?? 'USD').toUpperCase() },
              rail: flags.rail,
              ...(flags.description ? { description: flags.description } : {}),
              ...(flags['dry-run'] ? { dry_run: true } : {}),
            },
            ...idem(ctx),
          }),
        );
      }
      case 'payout': {
        if (!flags.payee)
          throw new Usage(
            'netaro payout --payee pye_… (--quote qt_… | --amount 1000.00 --currency AED)',
          );
        const body = flags.quote
          ? { payee_id: flags.payee, quote_id: flags.quote }
          : {
              payee_id: flags.payee,
              amount: {
                value: toMinor(String(flags.amount ?? '')),
                currency: String(flags.currency ?? '').toUpperCase(),
              },
              source_currency: String(flags.source ?? 'USDC'),
            };
        return show(
          ctx,
          await ctx.api.call('POST', '/v1/payouts', {
            token: key(ctx),
            body: { ...body, ...(flags['dry-run'] ? { dry_run: true } : {}) },
            ...idem(ctx),
          }),
        );
      }
      case 'escalate': {
        if (!sub) throw new Usage('netaro escalate <held-id> [--message "…"]');
        const field = sub.startsWith('po_') ? 'payout_id' : 'payment_id';
        return show(
          ctx,
          await ctx.api.call('POST', '/v1/escalations', {
            token: key(ctx),
            body: { [field]: sub, ...(flags.message ? { message: flags.message } : {}) },
            ...idem(ctx),
          }),
        );
      }
      case 'policies':
        return await policiesCmd(ctx, sub, rest);
      case 'plans':
        return await plansCmd(ctx, sub, rest);
      case 'sandbox': {
        if (sub !== 'deposit' || !rest[0])
          throw new Usage('netaro sandbox deposit <amount> [--currency USD]');
        return show(
          ctx,
          await ctx.api.call('POST', '/v1/sandbox/deposits', {
            token: key(ctx),
            body: {
              amount: {
                value: toMinor(rest[0]),
                currency: String(flags.currency ?? 'USD').toUpperCase(),
              },
            },
            ...idem(ctx),
          }),
        );
      }
      case 'get':
        return await getCmd(ctx, sub);
      case 'wait':
        return await waitCmd(ctx, sub);
      case 'activity': {
        if (flags.verify) {
          const r = await ctx.api.call('GET', '/v1/activity/verify', { token: key(ctx) });
          return show(ctx, r, (b) =>
            kv([
              ['chain', b.intact ? tone('passed', 'intact') : tone('failed', 'broken')],
              ['entries', b.entries],
              [
                'checkpoint',
                b.checkpoint ? `${b.checkpoint.signed_at} (kid ${b.checkpoint.kid})` : 'none yet',
              ],
              [
                'first broken',
                b.first_broken ? `${b.first_broken.seq}: ${b.first_broken.reason}` : null,
              ],
            ]),
          );
        }
        return show(
          ctx,
          await ctx.api.call('GET', '/v1/activity?order=desc&limit=50', { token: key(ctx) }),
        );
      }
      case 'requests': {
        if (!sub) throw new Usage('netaro requests <idempotency-key>');
        const active = activeAgent(ctx.profile, ctx.api.base);
        const token =
          (active ? secretFor(ctx.profile, ctx.api.base, active, 'api_key') : null) ?? claim(ctx);
        return show(
          ctx,
          await ctx.api.call('GET', `/v1/requests/${encodeURIComponent(sub)}`, { token }),
          (b) =>
            kv([
              ['request', b.idempotency_key],
              ['call', `${b.method} ${b.path}`],
              ['state', b.status],
              ['response', b.response_status],
            ]),
        );
      }
      case 'signin':
        return await signinCmd(ctx);
      case 'agents':
        return await agentsCmd(ctx, sub, rest[0]);
      case 'templates':
        return await templatesCmd(ctx, sub, rest[0]);
      case 'mcp': {
        const { runLocalMcp } = await import('./mcp-local');
        const { TOOLSET_NAMES } = await import('./local-tools');
        const raw = typeof flags.toolsets === 'string' ? flags.toolsets : '';
        const sets = raw
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean);
        const unknown = sets.filter((x) => !(TOOLSET_NAMES as readonly string[]).includes(x));
        if (unknown.length) {
          console.error(
            `Unknown toolset ${unknown.join(', ')}. The toolsets are ${TOOLSET_NAMES.join(', ')}; for example --toolsets operate,onboard.`,
          );
          return EXIT.usage;
        }
        await runLocalMcp({ api: ctx.api, profile, toolsets: sets });
        return EXIT.ok;
      }
      default:
        throw new Usage(`Unknown command ${cmd}. netaro --help lists them.`);
    }
  } catch (e) {
    if (e instanceof ProfileError) {
      console.error(e.message);
      return EXIT.error;
    }
    if (e instanceof Usage) {
      console.error(e.message);
      return EXIT.usage;
    }
    if (e instanceof UnreachableError || (e as Error).message === 'fetch failed') {
      const u = e instanceof UnreachableError ? e : unreachable(ctx.api.base, e);
      console.error(u.message);
      if (u.idempotencyKey)
        console.error(
          `  It may have gone through. Run the same command again with --idempotency-key ${u.idempotencyKey}: nothing runs twice.`,
        );
      return EXIT.error;
    }
    if (e instanceof TimeoutError) {
      console.error('The request timed out. Do not retry blindly: it may have gone through.');
      if (e.idempotencyKey) console.error(`  next: netaro requests ${e.idempotencyKey}`);
      return EXIT.error;
    }
    console.error(`Error: ${(e as Error).message}`);
    return EXIT.error;
  } finally {
    if (remember && ctx.api.seen.answered)
      writeProfile(profile, { base_url: String(flags.base).replace(/\/$/, '') });
  }
}

if (
  import.meta.url === `file://${process.argv[1]}` ||
  process.argv[1]?.endsWith('netaro.mjs') ||
  process.env.NETARO_CLI_MAIN ||
  process.env.NETARO_CLI_BUNDLE // set at build time in the published package (build.mjs)
) {
  run(process.argv.slice(2)).then(
    (code) => {
      // netaro mcp keeps running as the stdio server once it starts (EXIT.ok); an error exits.
      const serving =
        process.argv[2] === 'mcp' &&
        !process.argv.some((a) => /^(-h|-v|--help|--version)$/.test(a));
      if (!serving || code !== EXIT.ok) process.exit(code);
    },
    (e: Error) => {
      console.error(`Error: ${e.message}`);
      process.exit(EXIT.error);
    },
  );
}
