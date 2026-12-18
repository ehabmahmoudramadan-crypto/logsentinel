import { haversineKm, impliedSpeedKmh } from './geo';
import type { Alert, SentinelEvent, Severity } from './types';

export interface RuleSpec {
  id: string;
  name: string;
  severity: Severity;
  mitre: string[];
  /** one line, used in the rule table */
  claim: string;
  /** how it decides, in plain words */
  logic: string;
  window: string;
  source: string;
}

export const RULES: RuleSpec[] = [
  {
    id: 'LS-01',
    name: 'Repeated sign-in failures for one account',
    severity: 'high',
    mitre: ['T1110.001'],
    claim: 'One account, one address, many wrong passwords.',
    logic: '8 or more failed sign-ins for the same account from the same address inside 10 minutes.',
    window: '10 min',
    source: 'IdP',
  },
  {
    id: 'LS-02',
    name: 'Password spray across accounts',
    severity: 'high',
    mitre: ['T1110.003'],
    claim: 'One address trying a few passwords against many accounts.',
    logic: '6 or more distinct accounts failing from a single address inside 10 minutes.',
    window: '10 min',
    source: 'IdP',
  },
  {
    id: 'LS-03',
    name: 'Sign-in succeeds after a failure burst',
    severity: 'critical',
    mitre: ['T1078'],
    claim: 'The guessing stopped because it worked.',
    logic: 'A success for an account that failed 4 or more times from the same address in the previous 15 minutes.',
    window: '15 min',
    source: 'IdP',
  },
  {
    id: 'LS-04',
    name: 'Impossible travel',
    severity: 'high',
    mitre: ['T1078'],
    claim: 'Two countries, minutes apart.',
    logic: 'Consecutive successes for one account more than 500 km apart that imply over 900 km/h.',
    window: 'per session pair',
    source: 'IdP',
  },
  {
    id: 'LS-05',
    name: 'SSH password brute force',
    severity: 'high',
    mitre: ['T1110.001'],
    claim: 'A host being hammered on port 22.',
    logic: '15 or more failed SSH authentications from one address inside 5 minutes.',
    window: '5 min',
    source: 'sshd',
  },
  {
    id: 'LS-06',
    name: 'Injection payload in a request',
    severity: 'high',
    mitre: ['T1190'],
    claim: 'The request line contains an attack, not a typo.',
    logic: 'A query or path matching a SQL injection, script injection or traversal pattern.',
    window: 'per request',
    source: 'nginx',
  },
  {
    id: 'LS-07',
    name: 'Path enumeration',
    severity: 'medium',
    mitre: ['T1595.002'],
    claim: 'Someone is reading the site off a wordlist.',
    logic: '30 or more requests from one address inside 3 minutes where at least 70% are 404 or 403.',
    window: '3 min',
    source: 'nginx',
  },
  {
    id: 'LS-08',
    name: 'Bulk download to one address',
    severity: 'high',
    mitre: ['T1041'],
    claim: 'More leaves the building than a browser session explains.',
    logic: '12 MB or more served to a single address inside 10 minutes.',
    window: '10 min',
    source: 'nginx',
  },
  {
    id: 'LS-09',
    name: 'Privilege change outside working hours',
    severity: 'medium',
    mitre: ['T1098'],
    claim: 'A role granted at an hour nobody grants roles.',
    logic: 'A successful role change between 22:00 and 06:00 UTC.',
    window: 'per event',
    source: 'IdP',
  },
  {
    id: 'LS-10',
    name: 'MFA push fatigue',
    severity: 'medium',
    mitre: ['T1621'],
    claim: 'Repeated pushes until one is approved.',
    logic: '5 or more failed MFA challenges for one account inside 10 minutes.',
    window: '10 min',
    source: 'IdP',
  },
];

export const RULE_BY_ID: Record<string, RuleSpec> = Object.fromEntries(RULES.map((r) => [r.id, r]));

const MINUTE = 60_000;

export const INJECTION_PATTERNS: { name: string; re: RegExp }[] = [
  { name: 'UNION SELECT', re: /\bunion\b[\s+%]*\bselect\b/i },
  { name: 'script injection', re: /(<|%3c)\s*script|javascript:|onerror\s*=/i },
  { name: 'path traversal', re: /(\.\.\/){2,}|%2e%2e(%2f|\/)/i },
  { name: 'time-based SQL', re: /\bsleep\s*\(\s*\d|\bbenchmark\s*\(/i },
  { name: 'tautology', re: /\bor\b\s+1\s*=\s*1|\band\b\s+1\s*=\s*1/i },
  { name: 'schema probe', re: /information_schema|pg_catalog/i },
];

function makeAlert(
  rule: RuleSpec,
  seq: number,
  entity: Alert['entity'],
  events: SentinelEvent[],
  summary: string,
  metrics: Alert['metrics'],
  secondary?: Alert['secondary'],
): Alert {
  const sorted = [...events].sort((a, b) => a.ts - b.ts);
  return {
    id: `${rule.id}-${String(seq).padStart(3, '0')}`,
    ruleId: rule.id,
    ruleName: rule.name,
    severity: rule.severity,
    ts: sorted[0].ts,
    lastTs: sorted[sorted.length - 1].ts,
    entity,
    secondary,
    summary,
    mitre: rule.mitre,
    evidence: sorted.slice(0, 40).map((e) => e.id),
    metrics,
  };
}

/** Sliding window over time-sorted events; fires at most once per burst. */
function windowScan(
  events: SentinelEvent[],
  windowMs: number,
  test: (window: SentinelEvent[]) => boolean,
  onFire: (window: SentinelEvent[]) => void,
): void {
  let start = 0;
  for (let end = 0; end < events.length; end += 1) {
    while (events[end].ts - events[start].ts > windowMs) start += 1;
    const window = events.slice(start, end + 1);
    if (test(window)) {
      onFire(window);
      // the next window starts after this burst, so one burst is one alert
      start = end + 1;
    }
  }
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function groupBy<T>(items: T[], key: (item: T) => string | undefined): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const item of items) {
    const k = key(item);
    if (k === undefined) continue;
    const bucket = map.get(k);
    if (bucket) bucket.push(item);
    else map.set(k, [item]);
  }
  return map;
}

function fmtSpan(ms: number): string {
  const minutes = ms / MINUTE;
  if (minutes < 1) return `${Math.round(ms / 1000)} s`;
  return minutes < 10 ? `${minutes.toFixed(1)} min` : `${Math.round(minutes)} min`;
}

export interface RuleRun {
  alerts: Alert[];
  /** how many times each rule fired */
  counts: Record<string, number>;
}

export function runRules(events: SentinelEvent[]): RuleRun {
  const alerts: Alert[] = [];
  const seq: Record<string, number> = {};
  const next = (ruleId: string) => {
    seq[ruleId] = (seq[ruleId] ?? 0) + 1;
    return seq[ruleId];
  };

  const auth = events.filter((e) => e.source === 'idp');
  const failures = auth.filter((e) => e.result === 'failure' && e.user);
  const successes = auth.filter((e) => e.result === 'success' && e.user);

  // LS-01: one account, one address, many failures
  {
    const rule = RULE_BY_ID['LS-01'];
    for (const [key, group] of groupBy(failures, (e) => `${e.user}\u0000${e.ip}`)) {
      const [user, ip] = key.split('\u0000');
      windowScan(
        group,
        10 * MINUTE,
        (w) => w.length >= 8,
        (w) => {
          alerts.push(
            makeAlert(
              rule,
              next(rule.id),
              { type: 'ip', value: ip },
              w,
              `${w.length} failed sign-ins for ${user} from ${ip} in ${fmtSpan(w[w.length - 1].ts - w[0].ts)}.`,
              { failures: w.length, account: user },
              { type: 'user', value: user },
            ),
          );
        },
      );
    }
  }

  // LS-02: password spray
  {
    const rule = RULE_BY_ID['LS-02'];
    for (const [ip, group] of groupBy(failures, (e) => e.ip)) {
      windowScan(
        group,
        10 * MINUTE,
        (w) => new Set(w.map((e) => e.user)).size >= 6,
        (w) => {
          const accounts = new Set(w.map((e) => e.user));
          alerts.push(
            makeAlert(
              rule,
              next(rule.id),
              { type: 'ip', value: ip },
              w,
              `${accounts.size} accounts failed from ${ip} inside ${fmtSpan(w[w.length - 1].ts - w[0].ts)}, ${w.length} attempts in total.`,
              { accounts: accounts.size, failures: w.length },
            ),
          );
        },
      );
    }
  }

  // LS-03: success after a failure burst
  {
    const rule = RULE_BY_ID['LS-03'];
    for (const [key, group] of groupBy(successes, (e) => `${e.user}\u0000${e.ip}`)) {
      const [user, ip] = key.split('\u0000');
      const prior = failures.filter((e) => e.user === user && e.ip === ip);
      for (const success of group) {
        const recent = prior.filter((f) => f.ts <= success.ts && success.ts - f.ts <= 15 * MINUTE);
        if (recent.length >= 4) {
          alerts.push(
            makeAlert(
              rule,
              next(rule.id),
              { type: 'user', value: user },
              [...recent, success],
              `${user} signed in from ${ip} after ${recent.length} failures from the same address.`,
              { prior_failures: recent.length, ip },
              { type: 'ip', value: ip },
            ),
          );
        }
      }
    }
  }

  // LS-04: impossible travel
  {
    const rule = RULE_BY_ID['LS-04'];
    const located = successes.filter((e) => e.lat !== undefined && e.lon !== undefined);
    for (const [user, group] of groupBy(located, (e) => e.user)) {
      for (let i = 1; i < group.length; i += 1) {
        const a = group[i - 1];
        const b = group[i];
        if (a.lat === undefined || a.lon === undefined || b.lat === undefined || b.lon === undefined) continue;
        const km = haversineKm({ lat: a.lat, lon: a.lon }, { lat: b.lat, lon: b.lon });
        const speed = impliedSpeedKmh(km, b.ts - a.ts);
        if (km > 500 && speed > 900) {
          alerts.push(
            makeAlert(
              rule,
              next(rule.id),
              { type: 'user', value: user },
              [a, b],
              `${user} signed in from ${a.city} then ${b.city}, ${Math.round(km)} km apart, ${fmtSpan(b.ts - a.ts)} later (${Math.round(speed)} km/h).`,
              { distance_km: Math.round(km), implied_kmh: Math.round(speed), from: a.city ?? '?', to: b.city ?? '?' },
            ),
          );
        }
      }
    }
  }

  // LS-05: SSH brute force
  {
    const rule = RULE_BY_ID['LS-05'];
    const sshFails = events.filter((e) => e.source === 'sshd' && e.result === 'failure' && e.ip);
    for (const [ip, group] of groupBy(sshFails, (e) => e.ip)) {
      windowScan(
        group,
        5 * MINUTE,
        (w) => w.length >= 15,
        (w) => {
          const hosts = new Set(w.map((e) => e.host));
          const accounts = new Set(w.map((e) => e.user));
          alerts.push(
            makeAlert(
              rule,
              next(rule.id),
              { type: 'ip', value: ip },
              w,
              `${w.length} failed SSH passwords from ${ip} in ${fmtSpan(w[w.length - 1].ts - w[0].ts)} across ${accounts.size} account names on ${[...hosts].join(', ')}.`,
              { attempts: w.length, accounts: accounts.size, hosts: [...hosts].join(', ') },
            ),
          );
        },
      );
    }
  }

  // LS-06: injection payloads
  {
    const rule = RULE_BY_ID['LS-06'];
    for (const event of events) {
      if (event.source !== 'nginx' || !event.path) continue;
      // match on the decoded request line: `%20OR%201=1` is the same attack as
      // ` OR 1=1`, and a rule that only reads the encoded form misses it
      const probe = safeDecode(event.path);
      const hit = INJECTION_PATTERNS.find((p) => p.re.test(probe));
      if (!hit) continue;
      alerts.push(
        makeAlert(
          rule,
          next(rule.id),
          { type: 'ip', value: event.ip },
          [event],
          `${hit.name} in a request to ${(event.path ?? '').slice(0, 70)} from ${event.ip}, answered ${event.status}.`,
          { pattern: hit.name, status: event.status ?? 0, path: event.path ?? '' },
        ),
      );
    }
  }

  // LS-07: path enumeration
  {
    const rule = RULE_BY_ID['LS-07'];
    const requests = events.filter((e) => e.source === 'nginx' && e.path);
    for (const [ip, group] of groupBy(requests, (e) => e.ip)) {
      windowScan(
        group,
        3 * MINUTE,
        (w) => {
          const missing = w.filter((e) => e.status === 404 || e.status === 403).length;
          return w.length >= 30 && missing / w.length >= 0.7;
        },
        (w) => {
          const missing = w.filter((e) => e.status === 404 || e.status === 403).length;
          const paths = new Set(w.map((e) => e.path)).size;
          alerts.push(
            makeAlert(
              rule,
              next(rule.id),
              { type: 'ip', value: ip },
              w,
              `${w.length} requests from ${ip} in ${fmtSpan(w[w.length - 1].ts - w[0].ts)}, ${paths} distinct paths, ${Math.round((missing / w.length) * 100)}% of them missing.`,
              { requests: w.length, distinct_paths: paths, not_found_pct: Math.round((missing / w.length) * 100) },
            ),
          );
        },
      );
    }
  }

  // LS-08: bulk download
  {
    const rule = RULE_BY_ID['LS-08'];
    const served = events.filter((e) => e.source === 'nginx' && e.bytes);
    for (const [ip, group] of groupBy(served, (e) => e.ip)) {
      windowScan(
        group,
        10 * MINUTE,
        (w) => w.reduce((sum, e) => sum + (e.bytes ?? 0), 0) >= 12 * 1024 * 1024,
        (w) => {
          const total = w.reduce((sum, e) => sum + (e.bytes ?? 0), 0);
          alerts.push(
            makeAlert(
              rule,
              next(rule.id),
              { type: 'ip', value: ip },
              w,
              `${(total / 1024 / 1024).toFixed(1)} MB served to ${ip} across ${w.length} requests in ${fmtSpan(w[w.length - 1].ts - w[0].ts)}.`,
              { megabytes: Number((total / 1024 / 1024).toFixed(1)), requests: w.length },
            ),
          );
        },
      );
    }
  }

  // LS-09: privilege change outside working hours
  {
    const rule = RULE_BY_ID['LS-09'];
    for (const event of auth) {
      if (event.kind !== 'role_change' || event.result !== 'success') continue;
      const at = new Date(event.ts);
      const hour = at.getUTCHours();
      if (hour >= 6 && hour < 22) continue;
      const clock = `${String(hour).padStart(2, '0')}:${String(at.getUTCMinutes()).padStart(2, '0')}`;
      alerts.push(
        makeAlert(
          rule,
          next(rule.id),
          { type: 'user', value: event.user ?? 'unknown' },
          [event],
          `${event.user} granted ${event.role ?? 'a role'} at ${clock} UTC from ${event.ip}.`,
          { hour_utc: hour, role: event.role ?? '', ip: event.ip },
        ),
      );
    }
  }

  // LS-10: MFA fatigue
  {
    const rule = RULE_BY_ID['LS-10'];
    const mfaFails = auth.filter((e) => e.kind === 'mfa' && e.result === 'failure' && e.user);
    for (const [user, group] of groupBy(mfaFails, (e) => e.user)) {
      windowScan(
        group,
        10 * MINUTE,
        (w) => w.length >= 5,
        (w) => {
          const ips = new Set(w.map((e) => e.ip));
          alerts.push(
            makeAlert(
              rule,
              next(rule.id),
              { type: 'user', value: user },
              w,
              `${w.length} rejected MFA pushes for ${user} in ${fmtSpan(w[w.length - 1].ts - w[0].ts)} from ${[...ips].join(', ')}.`,
              { failures: w.length, addresses: ips.size },
            ),
          );
        },
      );
    }
  }

  alerts.sort((a, b) => (a.ts === b.ts ? a.id.localeCompare(b.id) : a.ts - b.ts));
  const counts: Record<string, number> = {};
  for (const rule of RULES) counts[rule.id] = 0;
  for (const alert of alerts) counts[alert.ruleId] = (counts[alert.ruleId] ?? 0) + 1;
  return { alerts, counts };
}
