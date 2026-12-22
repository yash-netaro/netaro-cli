// The published bundle (dist/netaro.mjs, built by build.mjs) runs on its own: no server, no network.
// The integration tests against a Netaro server live in the sandbox repository (test/cli).
//   npm run build && npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';

const here = join(import.meta.dirname, '..');
const bundle = join(here, 'dist', 'netaro.mjs');
const run = (...args) =>
  spawnSync(process.execPath, [bundle, ...args], {
    encoding: 'utf8',
    env: { ...process.env, NETARO_KEYCHAIN: 'off' },
  });

test('help lists the commands, netaro mcp and its toolsets', () => {
  const r = run('--help');
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /netaro mcp|mcp {2,}/);
  assert.match(r.stdout, /--toolsets operate,onboard,sandbox/);
});

test('an unknown toolset is a usage error (exit 2) naming the real ones', () => {
  const r = run('mcp', '--toolsets', 'payments');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Unknown toolset payments\. The toolsets are operate, onboard, sandbox/);
});

test('the bundle is self-contained: no imports outside node: built-ins', () => {
  const src = readFileSync(bundle, 'utf8');
  const outside = [...src.matchAll(/^import .* from ['"]([^'"]+)['"]/gm)]
    .map((m) => m[1])
    .filter((s) => !s.startsWith('node:'));
  assert.deepEqual(outside, []);
});

const pkg = JSON.parse(readFileSync(join(here, 'package.json'), 'utf8'));
const fresh = () => mkdtempSync(join(tmpdir(), 'netaro-cli-test-'));
/** Without blocking this process, which plays the server. */
const against = (base, config, ...args) =>
  new Promise((done) => {
    const p = spawn(process.execPath, [bundle, ...args, '--base', base], {
      env: { ...process.env, NETARO_KEYCHAIN: 'off', NETARO_CONFIG_DIR: config },
    });
    let stdout = '';
    let stderr = '';
    p.stdout.on('data', (d) => (stdout += d));
    p.stderr.on('data', (d) => (stderr += d));
    p.on('close', (status) => done({ status, stdout, stderr }));
  });
const serve = (handler) =>
  new Promise((done) => {
    const s = createServer(handler).listen(0, '127.0.0.1', () =>
      done({ base: `http://127.0.0.1:${s.address().port}`, close: () => s.close() }),
    );
  });
const ASK =
  'request-access --work-email dana@quillmere.example --company Quillmere --website https://quillmere.example --uses pay_suppliers --agent-name ap-agent --own-words Invoices.'.split(
    ' ',
  );
const plain = (r) => assert.doesNotMatch(r.stderr, /\n {4}at |undefined/);

test('--version prints the package version', () => {
  assert.equal(run('--version').stdout.trim(), pkg.version);
});

test('no answer, a site that is not Netaro, and a bad address: one clear message, exit 1 or 2', async () => {
  const closed = await serve(() => {});
  closed.close();
  const gone = await against(closed.base, fresh(), ...ASK);
  assert.equal(gone.status, 1);
  assert.match(
    gone.stderr,
    /Can't reach 127\.0\.0\.1:\d+: the connection was refused\. Check your/,
  );
  plain(gone);

  const site = await serve((_, res) => res.writeHead(404).end('<html>Not here</html>'));
  const config = fresh();
  for (const args of [ASK, ['mcp']]) {
    const r = await against(site.base, config, ...args);
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /not as the Netaro API/);
    plain(r);
  }
  site.close();
  // A mistyped address isn't remembered.
  assert.ok(!readdirSync(config).includes('config.json'));

  const bad = await against('not-an-address', fresh(), ...ASK);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /isn't an address/);
});

test('without a keychain: it says the secret is in plain text, keeps it 0600, never prints it', async () => {
  const token = `acr_poll_${'x'.repeat(40)}`;
  const api = await serve((_, res) =>
    res
      .writeHead(201, { 'content-type': 'application/json' })
      .end(JSON.stringify({ id: 'acr_1', status: 'awaiting_confirmation', poll_token: token })),
  );
  const config = fresh();
  const r = await against(api.base, config, ...ASK);
  api.close();
  assert.equal(r.status, 0, r.stderr);
  assert.match(
    r.stderr,
    /kept in plain text in .*secrets-access-acr_1\.json, readable only by your/,
  );
  assert.ok(!(r.stdout + r.stderr).includes(token));
  const file = join(config, 'secrets-access-acr_1.json');
  assert.ok(readFileSync(file, 'utf8').includes(token));
  assert.equal(statSync(file).mode & 0o777, 0o600);
});

test('nowhere to keep a secret: refused before anything is sent', async () => {
  let calls = 0;
  const api = await serve((_, res) => (calls++, res.end('{}')));
  const r = await against(api.base, '/dev/null/netaro', ...ASK);
  api.close();
  assert.equal(r.status, 1);
  assert.match(r.stderr, /nothing was sent/);
  assert.equal(calls, 0);
});

test('missing answers are listed together', () => {
  const r = run('request-access', '--company', 'Quillmere');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Missing --work-email, --website, --uses, --agent-name, --own-words/);
});

test('every file the package lists is there, and importing nothing is promised', () => {
  for (const f of pkg.files) assert.ok(statSync(join(here, f)).size > 0, f);
  assert.equal(pkg.exports, undefined);
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.license, 'Apache-2.0');
});

test('the licences of every bundled package ship with it', () => {
  const text = readFileSync(join(here, 'dist', 'THIRD-PARTY-LICENSES.txt'), 'utf8');
  const names = new Set(
    [
      ...readFileSync(bundle, 'utf8').matchAll(
        /^\/\/ .*node_modules\/((?:@[^/\n]+\/)?[^/\n]+)\//gm,
      ),
    ].map((m) => m[1]),
  );
  assert.ok(names.size > 5);
  for (const n of names) assert.match(text, new RegExp(`^- ${n} \\d`, 'm'));
});

test('request-access --help lists what to send', () => {
  const r = run('request-access', '--help');
  assert.equal(r.status, 0);
  for (const f of ['--work-email', '--uses', '--acts-for', 'pay_contractors'])
    assert.ok(r.stdout.includes(f), f);
});
