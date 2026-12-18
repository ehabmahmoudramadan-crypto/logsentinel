import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseCorpus, type CorpusFile } from '../src/lib/parse';
import type { ReputationSnapshot } from '../src/lib/reputation';
import type { CorpusManifest, GroundTruth, ParsedCorpus } from '../src/lib/types';

export interface Dataset {
  corpus: ParsedCorpus;
  groundTruth: GroundTruth;
  reputation: ReputationSnapshot;
  manifest: CorpusManifest;
}

const DIR = join(process.cwd(), 'public', 'corpus');

export function loadDataset(): Dataset {
  const files: CorpusFile[] = [
    { path: 'auth.jsonl', source: 'idp', text: readFileSync(join(DIR, 'auth.jsonl'), 'utf8') },
    { path: 'sshd.log', source: 'sshd', text: readFileSync(join(DIR, 'sshd.log'), 'utf8') },
    { path: 'nginx-access.log', source: 'nginx', text: readFileSync(join(DIR, 'nginx-access.log'), 'utf8') },
  ];
  return {
    corpus: parseCorpus(files),
    groundTruth: JSON.parse(readFileSync(join(DIR, 'ground-truth.json'), 'utf8')) as GroundTruth,
    reputation: JSON.parse(readFileSync(join(DIR, 'ip-reputation.json'), 'utf8')) as ReputationSnapshot,
    manifest: JSON.parse(readFileSync(join(DIR, 'manifest.json'), 'utf8')) as CorpusManifest,
  };
}

/** The campaign an event belongs to, or null for background traffic. */
export function campaignOf(groundTruth: GroundTruth): Map<string, string> {
  const map = new Map<string, string>();
  for (const [campaign, ids] of Object.entries(groundTruth.labels_by_campaign)) {
    for (const id of ids) map.set(id, campaign);
  }
  return map;
}
