#!/usr/bin/env node
// The page reads two generated artefacts next to index.html: the model the
// console scores with, and the evaluation results the research view renders.
// Copy them in at build time so public/ never holds a stale second copy.
import { copyFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const pairs = [
  ['ml/artifacts/model.json', 'public/model.json'],
  ['research/results.json', 'public/research.json'],
];

mkdirSync('public', { recursive: true });
for (const [from, to] of pairs) {
  copyFileSync(join(process.cwd(), from), join(process.cwd(), to));
  console.log(`${from} -> ${to}`);
}
