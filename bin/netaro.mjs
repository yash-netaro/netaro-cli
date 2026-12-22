#!/usr/bin/env node
/* global process, console, URL */
// In a checkout the TypeScript entry point runs through tsx. The published package has no src/:
// it runs the bundle (dist/, built by build.mjs).
import { existsSync } from 'node:fs';

const NEEDS = 22;
if (Number(process.versions.node.split('.')[0]) < NEEDS) {
  // Before anything newer is loaded, so an old Node says this and not a stack trace.
  console.error(
    `netaro needs Node.js ${NEEDS} or later; this is ${process.version}. Install a newer one from https://nodejs.org, then run the same command again.`,
  );
  process.exitCode = 1;
} else {
  const src = new URL('../src/main.ts', import.meta.url);
  const start = existsSync(src)
    ? import('tsx/esm/api').then((tsx) => {
        tsx.register();
        return import(src.href);
      })
    : import(new URL('../dist/netaro.mjs', import.meta.url).href);
  start.catch((e) => {
    console.error(`netaro could not start: ${e.message}`);
    process.exitCode = 1;
  });
}
