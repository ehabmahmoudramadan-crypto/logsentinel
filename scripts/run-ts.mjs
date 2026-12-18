#!/usr/bin/env node
// Bundle a TypeScript entry with the esbuild that already ships with Vite, then
// run it. Keeps the research scripts in the same language as the engine they
// exercise, without adding a runtime loader.
import { build } from 'esbuild';
import { spawnSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const entry = process.argv[2];
if (!entry) {
  console.error('usage: node scripts/run-ts.mjs <entry.ts>');
  process.exit(1);
}

const dir = mkdtempSync(join(tmpdir(), 'logsentinel-'));
const outfile = join(dir, 'entry.mjs');
await build({
  entryPoints: [entry],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  outfile,
  logLevel: 'error',
  external: ['node:*'],
});

const result = spawnSync(process.execPath, [outfile], { stdio: 'inherit' });
process.exit(result.status ?? 1);
