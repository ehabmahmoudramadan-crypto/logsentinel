import { computeFeatures, scoreRow, type LinearModel } from './features';
import { buildIncidents } from './incidents';
import { parseCorpus, type CorpusFile } from './parse';
import type { ReputationSnapshot } from './reputation';
import { runRules } from './rules';
import type {
  Alert,
  CorpusManifest,
  GroundTruth,
  Incident,
  ParsedCorpus,
  SentinelEvent,
} from './types';

export interface Tally {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface ResearchResults {
  generated_by: string;
  corpus: {
    tenant: string;
    day: string;
    seed: number;
    events: number;
    attack_events: number;
    benign_events: number;
    campaigns: number;
    parse_issues: number;
    files: { path: string; source: string; lines: number; events: number }[];
  };
  rules: {
    alerts: number;
    per_rule: Record<string, number>;
    rule_count: number;
    fired_rules: number;
    event_level: Tally;
    campaign_level: { caught: number; total: number };
    median_first_alert_seconds: number | null;
  };
  model: {
    features: string[];
    threshold: number;
    runs: number;
    design: string;
    event_level: Tally;
    campaign_level: { caught: number; total: number };
    sweep: ({ threshold: number } & Tally)[];
    per_run_false_positives: number;
  };
  hybrid: {
    rule: string;
    event_level: Tally;
    campaign_level: { caught: number; total: number };
  };
  campaigns: {
    id: string;
    name: string;
    mitre: string[];
    events: number;
    expected_rules: string[];
    rules_fired: string[];
    rule_caught: number;
    ml_caught: number;
    hybrid_caught: number;
    first_alert_seconds: number | null;
    first_alert_clock: string | null;
  }[];
  rules_table: {
    id: string;
    name: string;
    severity: string;
    mitre: string[];
    window: string;
    source: string;
    logic: string;
    fired: number;
  }[];
  limits: string[];
}

export interface LoadedDay {
  manifest: CorpusManifest;
  groundTruth: GroundTruth;
  reputation: ReputationSnapshot;
  model: LinearModel;
  results: ResearchResults;
  corpus: ParsedCorpus;
  alerts: Alert[];
  counts: Record<string, number>;
  incidents: Incident[];
  events: SentinelEvent[];
  scores: Map<string, number>;
}

const base = import.meta.env.BASE_URL;

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(`${base}${path}`, { cache: 'no-cache' });
  if (!response.ok) throw new Error(`${path} returned ${response.status}`);
  return (await response.json()) as T;
}

async function getText(path: string): Promise<string> {
  const response = await fetch(`${base}corpus/${path}`, { cache: 'no-cache' });
  if (!response.ok) throw new Error(`corpus/${path} returned ${response.status}`);
  return response.text();
}

export async function loadDay(): Promise<LoadedDay> {
  const [manifest, groundTruth, reputation, model, results] = await Promise.all([
    getJson<CorpusManifest>('corpus/manifest.json'),
    getJson<GroundTruth>('corpus/ground-truth.json'),
    getJson<ReputationSnapshot>('corpus/ip-reputation.json'),
    getJson<LinearModel>('model.json'),
    getJson<ResearchResults>('research.json'),
  ]);

  const texts = await Promise.all(manifest.files.map((file) => getText(file.path)));
  const files: CorpusFile[] = manifest.files.map((file, i) => ({
    path: file.path,
    source: file.source,
    text: texts[i],
  }));

  const corpus = parseCorpus(files);
  const { alerts, counts } = runRules(corpus.events);
  const incidents = buildIncidents(alerts);
  const features = computeFeatures(corpus.events, reputation);
  const scores = new Map(features.map((row) => [row.id, scoreRow(model, row.features)]));

  return {
    manifest,
    groundTruth,
    reputation,
    model,
    results,
    corpus,
    alerts,
    counts,
    incidents,
    events: corpus.events,
    scores,
  };
}
