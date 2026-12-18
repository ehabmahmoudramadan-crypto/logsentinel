import type { EventKind, Outcome, ParseIssue, ParsedCorpus, SentinelEvent, SourceKind } from './types';

const MONTHS: Record<string, number> = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};

const YEAR = 2026;

function isoToMs(value: string): number | null {
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

/** `17/Dec/2026:14:05:11 +0000` -> epoch ms. nginx writes local time plus an offset. */
function nginxToMs(value: string): number | null {
  const m = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})$/.exec(value.trim());
  if (!m) return null;
  const [, d, mon, y, hh, mm, ss, off] = m;
  const month = MONTHS[mon];
  if (month === undefined) return null;
  const sign = off[0] === '-' ? -1 : 1;
  const offsetMinutes = sign * (Number(off.slice(1, 3)) * 60 + Number(off.slice(3, 5)));
  return Date.UTC(Number(y), month, Number(d), Number(hh), Number(mm), Number(ss)) - offsetMinutes * 60_000;
}

/** `Dec 17 03:12:44` -> epoch ms. syslog carries no year and no zone; the corpus is UTC. */
function syslogToMs(mon: string, day: string, time: string): number | null {
  const month = MONTHS[mon];
  if (month === undefined) return null;
  const [hh, mm, ss] = time.split(':').map(Number);
  return Date.UTC(YEAR, month, Number(day), hh, mm, ss);
}

interface AuthJson {
  ts?: string;
  event?: string;
  result?: string;
  user?: string;
  ip?: string;
  geo?: { city?: string; country?: string; lat?: number; lon?: number };
  ua?: string;
  mfa?: string;
  service?: string;
  session?: string | null;
  role?: string;
  target?: string;
}

function outcome(value: string | undefined): Outcome | undefined {
  if (value === 'success' || value === 'failure' || value === 'denied') return value;
  return undefined;
}

export function parseAuthLine(raw: string, id: string, line: number): SentinelEvent {
  const row = JSON.parse(raw) as AuthJson;
  if (!row.ts || !row.ip) throw new Error('missing ts or ip');
  const ts = isoToMs(row.ts);
  if (ts === null) throw new Error(`unreadable timestamp ${row.ts}`);
  const kind: EventKind = row.event === 'mfa' ? 'mfa' : row.event === 'role_change' ? 'role_change' : 'auth';
  return {
    id,
    ts,
    source: 'idp',
    kind,
    user: row.user,
    ip: row.ip,
    city: row.geo?.city,
    country: row.geo?.country,
    lat: row.geo?.lat,
    lon: row.geo?.lon,
    ua: row.ua,
    service: row.service,
    result: outcome(row.result),
    mfa: row.mfa,
    session: row.session ?? null,
    role: row.role,
    target: row.target,
    raw,
    line,
  };
}

const SSHD = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[(\d+)\]:\s*(.*)$/;

export function parseSshdLine(raw: string, id: string, line: number): SentinelEvent {
  const m = SSHD.exec(raw);
  if (!m) throw new Error('not an sshd syslog line');
  const [, mon, day, time, host, , message] = m;
  const ts = syslogToMs(mon, day, time);
  if (ts === null) throw new Error('unreadable timestamp');

  const base = { id, ts, source: 'sshd' as SourceKind, host, raw, line };

  const fail = /^Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)/.exec(message);
  if (fail) {
    return { ...base, kind: 'ssh', user: fail[1], ip: fail[2], result: 'failure', service: 'ssh' };
  }
  const ok = /^Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)/.exec(message);
  if (ok) {
    return { ...base, kind: 'ssh', user: ok[1], ip: ok[2], result: 'success', service: 'ssh' };
  }
  const invalid = /^Invalid user (\S+) from (\S+) port (\d+)/.exec(message);
  if (invalid) {
    return { ...base, kind: 'ssh', user: invalid[1], ip: invalid[2], result: 'failure', service: 'ssh' };
  }
  const closed = /^Connection closed by authenticating user (\S+) (\S+) port/.exec(message);
  if (closed) {
    return { ...base, kind: 'ssh', user: closed[1], ip: closed[2], result: 'failure', service: 'ssh' };
  }
  const disconnected = /^Disconnected from invalid user (\S+) (\S+) port/.exec(message);
  if (disconnected) {
    return { ...base, kind: 'ssh', user: disconnected[1], ip: disconnected[2], result: 'failure', service: 'ssh' };
  }
  const session = /^pam_unix\(sshd:session\): session (opened|closed) for user (\S+)/.exec(message);
  if (session) {
    return { ...base, kind: 'session', user: session[2], ip: '', service: 'ssh' };
  }
  throw new Error('sshd line did not match a known message');
}

const NGINX =
  /^(\S+)\s+-\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+([^"]*)"\s+(\d{3})\s+(\d+|-)\s+"([^"]*)"\s+"([^"]*)"(?:\s+rt=([\d.]+))?/;

export function parseNginxLine(raw: string, id: string, line: number): SentinelEvent {
  const m = NGINX.exec(raw);
  if (!m) throw new Error('not a combined-format request line');
  const [, ip, userField, stamp, method, path, , status, bytes, , ua, rt] = m;
  const ts = nginxToMs(stamp);
  if (ts === null) throw new Error(`unreadable timestamp ${stamp}`);
  return {
    id,
    ts,
    source: 'nginx',
    kind: 'http',
    ip,
    user: userField === '-' ? undefined : userField,
    method,
    path,
    status: Number(status),
    bytes: bytes === '-' ? 0 : Number(bytes),
    ua,
    rt: rt ? Number(rt) : undefined,
    raw,
    line,
  };
}

const PARSERS: Record<SourceKind, (raw: string, id: string, line: number) => SentinelEvent> = {
  idp: parseAuthLine,
  sshd: parseSshdLine,
  nginx: parseNginxLine,
};

export const ID_PREFIX: Record<SourceKind, string> = { idp: 'idp', sshd: 'sshd', nginx: 'web' };

/** Parse one source's text. Ids match the ones the generator wrote into the ground truth. */
export function parseSource(
  text: string,
  source: SourceKind,
  file: string,
): { events: SentinelEvent[]; issues: ParseIssue[] } {
  const events: SentinelEvent[] = [];
  const issues: ParseIssue[] = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    if (raw.trim() === '') continue;
    const id = `${ID_PREFIX[source]}-${String(events.length + 1).padStart(4, '0')}`;
    try {
      events.push(PARSERS[source](raw, id, i + 1));
    } catch (error) {
      issues.push({
        source,
        file,
        line: i + 1,
        reason: error instanceof Error ? error.message : 'unparseable',
        raw,
      });
    }
  }
  return { events, issues };
}

export interface CorpusFile {
  path: string;
  source: SourceKind;
  text: string;
}

export function parseCorpus(files: CorpusFile[]): ParsedCorpus {
  const events: SentinelEvent[] = [];
  const issues: ParseIssue[] = [];
  const report: ParsedCorpus['files'] = [];
  for (const file of files) {
    const result = parseSource(file.text, file.source, file.path);
    events.push(...result.events);
    issues.push(...result.issues);
    report.push({ path: file.path, source: file.source, lines: result.events.length + result.issues.length, events: result.events.length });
  }
  events.sort((a, b) => (a.ts === b.ts ? a.id.localeCompare(b.id) : a.ts - b.ts));
  return { events, issues, files: report };
}
