// Builds the published @netaro/cli: one self-contained ES module, no runtime dependencies, and
// beside it the licences of the packages bundled into it.
//   node build.mjs   (npm pack and npm publish run it through prepack)
import { build } from 'esbuild';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';

const here = import.meta.dirname;
const { version } = JSON.parse(readFileSync(join(here, 'package.json'), 'utf8'));
const { metafile } = await build({
  entryPoints: [join(here, 'src', 'main.ts')],
  outfile: join(here, 'dist', 'netaro.mjs'),
  absWorkingDir: here,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  metafile: true,
  // Their licences go in THIRD-PARTY-LICENSES.txt (below), whole, rather than as scattered comments.
  legalComments: 'none',
  banner: {
    js: "import { createRequire as __netaroRequire } from 'node:module'; const require = __netaroRequire(import.meta.url);",
  },
  define: {
    'process.env.NETARO_CLI_BUNDLE': '"1"',
    'process.env.NETARO_CLI_VERSION': JSON.stringify(version),
  },
  logLevel: 'warning',
});

/** Licences that let their code ship inside an Apache 2.0 package, with their notice. */
const ALLOWED = new Set(['MIT', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'Apache-2.0']);
const bundled = new Map();
for (const input of Object.keys(metafile.inputs)) {
  const file = resolve(here, input);
  const at = file.lastIndexOf(`${sep}node_modules${sep}`);
  if (at < 0) {
    if (relative(join(here, 'src'), file).startsWith('..'))
      throw new Error(`${input} is neither this package's source nor an npm package.`);
    continue;
  }
  const parts = file.slice(at + 14).split(sep);
  const name = parts.slice(0, parts[0].startsWith('@') ? 2 : 1).join('/');
  const dir = join(file.slice(0, at + 14), name);
  if (bundled.has(dir)) continue;
  const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  if (pkg.private || !ALLOWED.has(pkg.license))
    throw new Error(`${name}: licence ${pkg.license} isn't on the allowed list (build.mjs).`);
  const texts = readdirSync(dir).filter((f) => /^(licen[cs]e|copying|notice)/i.test(f));
  if (!texts.length) throw new Error(`${name} ships no licence text.`);
  const body = texts.map((f) => readFileSync(join(dir, f), 'utf8').trim()).join('\n\n');
  bundled.set(dir, { title: `${name} ${pkg.version} (${pkg.license})`, body });
}
const list = [...bundled.values()].sort((a, b) => (a.title < b.title ? -1 : 1));
writeFileSync(
  join(here, 'dist', 'THIRD-PARTY-LICENSES.txt'),
  `dist/netaro.mjs includes code from these packages, each under its own licence:\n\n${list
    .map((p) => `- ${p.title}`)
    .join('\n')}\n\n${list
    .map((p) => `${'='.repeat(80)}\n${p.title}\n${'='.repeat(80)}\n\n${p.body}\n`)
    .join('\n')}`,
);
