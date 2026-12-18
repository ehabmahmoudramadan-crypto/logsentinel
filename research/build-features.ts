import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { computeFeatures, FEATURE_NAMES } from '../src/lib/features';
import { campaignOf, loadDataset } from './dataset.node';

// Feature extraction happens once, in the detector's own code, and the result is
// committed. The trainer in ml/ never re-implements it, so the browser and the
// model cannot drift apart.

const { corpus, groundTruth, reputation } = loadDataset();
const rows = computeFeatures(corpus.events, reputation);
const campaign = campaignOf(groundTruth);

const payload = {
  generated_by: 'research/build-features.ts',
  corpus_seed: groundTruth.seed,
  feature_names: [...FEATURE_NAMES],
  counts: {
    events: rows.length,
    labelled_attack_events: rows.filter((r) => campaign.has(r.id)).length,
    campaigns: groundTruth.campaigns.length,
  },
  rows: rows.map((row) => ({
    id: row.id,
    campaign: campaign.get(row.id) ?? null,
    f: row.features,
  })),
};

const out = join(process.cwd(), 'ml', 'artifacts');
mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'training-set.json'), JSON.stringify(payload));
console.log(
  `wrote ml/artifacts/training-set.json: ${payload.counts.events} rows, ` +
    `${payload.counts.labelled_attack_events} labelled attack events, ${payload.feature_names.length} features`,
);
