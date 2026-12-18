// The normalised shape every parser produces. Rules, features and the UI all
// read this and nothing else, so a new log format only means a new parser.

export type SourceKind = 'idp' | 'sshd' | 'nginx';

export type EventKind = 'auth' | 'mfa' | 'role_change' | 'ssh' | 'session' | 'http';

export type Outcome = 'success' | 'failure' | 'denied';

export interface SentinelEvent {
  id: string;
  /** epoch milliseconds */
  ts: number;
  source: SourceKind;
  kind: EventKind;
  host?: string;
  user?: string;
  ip: string;
  city?: string;
  country?: string;
  lat?: number;
  lon?: number;
  ua?: string;
  service?: string;
  result?: Outcome;
  mfa?: string;
  session?: string | null;
  role?: string;
  target?: string;
  method?: string;
  path?: string;
  status?: number;
  bytes?: number;
  rt?: number;
  /** the line as it arrived, kept for the evidence view */
  raw: string;
  /** 1-based line number inside its file */
  line: number;
}

export interface ParseIssue {
  source: SourceKind;
  file: string;
  line: number;
  reason: string;
  raw: string;
}

export interface ParsedCorpus {
  events: SentinelEvent[];
  issues: ParseIssue[];
  files: { path: string; source: SourceKind; lines: number; events: number }[];
}

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface Alert {
  id: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  /** when the first contributing event happened */
  ts: number;
  lastTs: number;
  /** what the alert is about: an address, an account, or both */
  entity: { type: 'ip' | 'user' | 'host'; value: string };
  /** secondary entity, e.g. the account a burst of guesses targeted */
  secondary?: { type: 'ip' | 'user' | 'host'; value: string };
  summary: string;
  mitre: string[];
  evidence: string[];
  /** counts the rule looked at, so the UI can show its work */
  metrics: Record<string, number | string>;
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  firstTs: number;
  lastTs: number;
  alerts: Alert[];
  eventIds: string[];
  entities: { type: 'ip' | 'user' | 'host'; value: string }[];
  mitre: string[];
  narrative: string;
}

/** The labels the generator wrote, used only for evaluation and for the honesty strip. */
export interface GroundTruth {
  generated_by: string;
  seed: number;
  written_before_detection: boolean;
  note: string;
  campaigns: {
    id: string;
    name: string;
    mitre: string[];
    expected_rules: string[];
    ip: string;
    event_count: number;
  }[];
  labels_by_campaign: Record<string, string[]>;
  attack_event_ids: string[];
}

export interface CorpusManifest {
  tenant: string;
  generated_by: string;
  seed: number;
  day_start: string;
  day_end: string;
  timezone: string;
  files: { path: string; source: SourceKind; format: string; events: number; description: string }[];
  expected_parse_errors: number;
}
