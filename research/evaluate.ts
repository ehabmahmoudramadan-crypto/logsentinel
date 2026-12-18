import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { computeFeatures, scoreRow, type LinearModel } from '../src/lib/features';
import { RULES, runRules } from '../src/lib/rules';
import type { Alert } from '../src/lib/types';
import { loadDataset } from './dataset.node';

// The evaluation harness. Everything the research page shows is computed here,
// from the committed corpus, the committed rule set and the committed model
// artefacts. `npm run research` regenerates it; CI runs the same command before
// every deploy, so a number on that page cannot go stale.

interface FoldModel extends LinearModel {
  index: number;
  held_out_campaign: string;
}

interface Tally {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
}

function scores(t: Tally) {
  const precision = t.tp + t.fp ? t.tp / (t.tp + t.fp) : 0;
  const recall = t.tp + t.fn ? t.tp / (t.tp + t.fn) : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  return {
    ...t,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
  };
}

const ART = join(process.cwd(), 'ml', 'artifacts');
const { corpus, groundTruth, reputation, manifest } = loadDataset();
const model = JSON.parse(readFileSync(join(ART, 'model.json'), 'utf8')) as LinearModel;
const foldsPayload = JSON.parse(readFileSync(join(ART, 'folds.json'), 'utf8')) as {
  folds: FoldModel[];
  fold_of_event: Record<string, number>;
};

const events = corpus.events;
const features = computeFeatures(events, reputation);
const featureById = new Map(features.map((row) => [row.id, row.features]));

// ---------- rules ----------
const { alerts, counts } = runRules(events);
const evidenceByEvent = new Map<string, Alert[]>();
for (const alert of alerts) {
  for (const id of alert.evidence) {
    const list = evidenceByEvent.get(id) ?? [];
    list.push(alert);
    evidenceByEvent.set(id, list);
  }
}

const attackIds = new Set(groundTruth.attack_event_ids);
const ruleTally: Tally = { tp: 0, fp: 0, fn: 0, tn: 0 };
for (const event of events) {
  const flagged = evidenceByEvent.has(event.id);
  const isAttack = attackIds.has(event.id);
  if (isAttack && flagged) ruleTally.tp += 1;
  else if (isAttack) ruleTally.fn += 1;
  else if (flagged) ruleTally.fp += 1;
  else ruleTally.tn += 1;
}

// ---------- the model, one campaign held out at a time ----------
const folds = foldsPayload.folds;
const benignEvents = events.filter((event) => !attackIds.has(event.id));

// Every fold model is run over the whole benign day, so each model's false
// positives are counted the same way its true positives are.
const benignScores = folds.map((fold) =>
  benignEvents.map((event) => scoreRow(fold, featureById.get(event.id) ?? [])),
);

const attackScore = new Map<string, number>();
for (const event of events) {
  if (!attackIds.has(event.id)) continue;
  const foldIndex = foldsPayload.fold_of_event[event.id];
  const fold = folds[foldIndex];
  attackScore.set(event.id, scoreRow(fold, featureById.get(event.id) ?? []));
}

function mlTally(threshold: number): Tally {
  let tp = 0;
  let fn = 0;
  for (const id of groundTruth.attack_event_ids) {
    const s = attackScore.get(id) ?? 0;
    if (s >= threshold) tp += 1;
    else fn += 1;
  }
  let fp = 0;
  for (const perFold of benignScores) {
    fp += perFold.filter((s) => s >= threshold).length;
  }
  const tn = benignEvents.length * folds.length - fp;
  return { tp, fp, fn, tn };
}

// The operating threshold is the one training chose; the sweep is only there to
// show what moving it would cost. Using one number in both places means the page
// and the training report can be checked against each other.
const threshold = model.threshold;
const sweep = [0.1, 0.15, 0.2, 0.25, 0.3, threshold, 0.4, 0.45, 0.5, 0.55, 0.6, 0.65, 0.7, 0.8, 0.9]
  .filter((v, i, all) => all.indexOf(v) === i)
  .sort((a, b) => a - b);
const sweepRows = sweep.map((t) => ({ threshold: t, ...scores(mlTally(t)) }));
const mlTallyAt = mlTally(threshold);

// ---------- hybrid: the rule set, or the model, inside each of the 8 runs ----------
function hybridTally(t: number): Tally {
  let tp = 0;
  let fn = 0;
  for (const id of groundTruth.attack_event_ids) {
    const byRule = evidenceByEvent.has(id);
    const byModel = (attackScore.get(id) ?? 0) >= t;
    if (byRule || byModel) tp += 1;
    else fn += 1;
  }
  let fp = 0;
  for (let k = 0; k < folds.length; k += 1) {
    const modelFlags = new Set<string>();
    benignEvents.forEach((event, i) => {
      if (benignScores[k][i] >= t) modelFlags.add(event.id);
    });
    for (const event of benignEvents) {
      if (evidenceByEvent.has(event.id) || modelFlags.has(event.id)) fp += 1;
    }
  }
  const tn = benignEvents.length * folds.length - fp;
  return { tp, fp, fn, tn };
}

const hybridTallyAt = hybridTally(threshold);

// ---------- campaign level ----------
const campaignTable = groundTruth.campaigns.map((c) => {
  const ids = groundTruth.labels_by_campaign[c.id] ?? [];
  const ruleAlerts = alerts.filter((alert) => alert.evidence.some((id) => ids.includes(id)));
  const ruleCaught = ids.filter((id) => evidenceByEvent.has(id)).length;
  const mlCaught = ids.filter((id) => (attackScore.get(id) ?? 0) >= threshold).length;
  const hybridCaught = ids.filter(
    (id) => evidenceByEvent.has(id) || (attackScore.get(id) ?? 0) >= threshold,
  ).length;
  const firstAttackTs = Math.min(
    ...ids.map((id) => events.find((event) => event.id === id)?.ts ?? Number.POSITIVE_INFINITY),
  );
  const firstAlert = ruleAlerts.filter((alert) => alert.evidence.some((id) => ids.includes(id)))[0];
  const clockOf = (ts: number) => {
    const at = new Date(ts);
    return `${String(at.getUTCHours()).padStart(2, '0')}:${String(at.getUTCMinutes()).padStart(2, '0')}`;
  };
  return {
    id: c.id,
    name: c.name,
    mitre: c.mitre,
    events: ids.length,
    expected_rules: c.expected_rules,
    rules_fired: [...new Set(ruleAlerts.map((alert) => alert.ruleId))],
    rule_caught: ruleCaught,
    ml_caught: mlCaught,
    hybrid_caught: hybridCaught,
    first_alert_seconds:
      firstAlert && Number.isFinite(firstAttackTs)
        ? Math.round((firstAlert.ts - firstAttackTs) / 1000)
        : null,
    first_alert_clock: firstAlert ? clockOf(firstAlert.ts) : null,
  };
});

// ---------- what the page renders ----------
const results = {
  generated_by: 'research/evaluate.ts',
  corpus: {
    tenant: manifest.tenant,
    day: manifest.day_start,
    seed: groundTruth.seed,
    events: events.length,
    attack_events: groundTruth.attack_event_ids.length,
    benign_events: benignEvents.length,
    campaigns: groundTruth.campaigns.length,
    parse_issues: corpus.issues.length,
    files: corpus.files,
  },
  rules: {
    alerts: alerts.length,
    per_rule: counts,
    rule_count: RULES.length,
    fired_rules: Object.values(counts).filter((n) => n > 0).length,
    event_level: scores(ruleTally),
    campaign_level: {
      caught: campaignTable.filter((c) => c.rule_caught > 0).length,
      total: campaignTable.length,
    },
    median_first_alert_seconds: (() => {
      const values = campaignTable
        .map((c) => c.first_alert_seconds)
        .filter((v): v is number => v !== null)
        .sort((a, b) => a - b);
      if (values.length === 0) return null;
      return values[Math.floor(values.length / 2)];
    })(),
  },
  model: {
    features: model.feature_names ?? model.featureNames ?? [],
    threshold,
    runs: folds.length,
    design: 'leave one campaign out',
    event_level: scores(mlTallyAt),
    campaign_level: {
      caught: campaignTable.filter((c) => c.ml_caught > 0).length,
      total: campaignTable.length,
    },
    sweep: sweepRows,
    per_run_false_positives: Number((mlTallyAt.fp / folds.length).toFixed(1)),
  },
  hybrid: {
    rule: 'rule fires, or the model scores the event at or above its threshold',
    event_level: scores(hybridTallyAt),
    campaign_level: {
      caught: campaignTable.filter((c) => c.hybrid_caught > 0).length,
      total: campaignTable.length,
    },
  },
  campaigns: campaignTable,
  rules_table: RULES.map((rule) => ({
    id: rule.id,
    name: rule.name,
    severity: rule.severity,
    mitre: rule.mitre,
    window: rule.window,
    source: rule.source,
    logic: rule.logic,
    fired: counts[rule.id] ?? 0,
  })),
  limits: [
    'The corpus was written by the same person who wrote the rules. That is the main threat to these numbers: the attacks are shaped like the rules that look for them.',
    'The event count is small: ' + events.length + ' events, ' + groundTruth.attack_event_ids.length + ' of them planted attack traffic. A single campaign moves the percentages by several points.',
    'The model row is pooled over ' + folds.length + ' leave-one-out runs, so the same benign event is counted once per run. It is not comparable to the rule row event for event.',
    'The attackers in the corpus mostly used scripted clients, and the model leans on that. A real adversary sending a normal browser user agent would cost it recall it cannot recover.',
    'Two addresses the rules never saw coming were left unlisted in the reputation snapshot on purpose, and one benign session came from a listed proxy exit. Reputation is a hint here, not a verdict.',
  ],
};

const out = join(process.cwd(), 'research');
mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'results.json'), JSON.stringify(results, null, 2) + '\n');
writeFileSync(
  join(out, 'engine-alerts.json'),
  JSON.stringify(
    {
      generated_by: 'research/evaluate.ts',
      note: 'The browser engine run, kept so the Python port in backend/app/rules.py can be checked against it.',
      alerts: alerts.map((alert) => ({
        id: alert.id,
        rule: alert.ruleId,
        entity: alert.entity.value,
        events: alert.evidence.length,
      })),
      counts,
    },
    null,
    2,
  ) + '\n',
);

const pct = (v: number) => `${(v * 100).toFixed(1)}%`;
console.log(`rules : ${alerts.length} alerts, P ${pct(results.rules.event_level.precision)} R ${pct(results.rules.event_level.recall)} F1 ${pct(results.rules.event_level.f1)}`);
console.log(`model : t=${threshold} P ${pct(results.model.event_level.precision)} R ${pct(results.model.event_level.recall)} F1 ${pct(results.model.event_level.f1)}`);
console.log(`hybrid: P ${pct(results.hybrid.event_level.precision)} R ${pct(results.hybrid.event_level.recall)} F1 ${pct(results.hybrid.event_level.f1)}`);
console.log('campaigns caught:', campaignTable.map((c) => `${c.id}:${c.rule_caught}/${c.events}/${c.ml_caught}`).join(' '));
