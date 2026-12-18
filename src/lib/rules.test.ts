import { describe, expect, it } from 'vitest';
import { runRules } from './rules';
import type { SentinelEvent } from './types';

const T0 = Date.UTC(2026, 11, 17, 8, 0, 0);

function auth(offsetSeconds: number, overrides: Partial<SentinelEvent> = {}): SentinelEvent {
  return {
    id: `idp-${offsetSeconds}`,
    ts: T0 + offsetSeconds * 1000,
    source: 'idp',
    kind: 'auth',
    user: 'a.user',
    ip: '203.0.113.10',
    result: 'failure',
    raw: 'synthetic',
    line: offsetSeconds,
    ...overrides,
  };
}

function ssh(offsetSeconds: number, overrides: Partial<SentinelEvent> = {}): SentinelEvent {
  return {
    id: `sshd-${offsetSeconds}`,
    ts: T0 + offsetSeconds * 1000,
    source: 'sshd',
    kind: 'ssh',
    host: 'auth-01',
    user: 'root',
    ip: '198.51.100.9',
    result: 'failure',
    raw: 'synthetic',
    line: offsetSeconds,
    ...overrides,
  };
}

function http(offsetSeconds: number, overrides: Partial<SentinelEvent> = {}): SentinelEvent {
  return {
    id: `web-${offsetSeconds}`,
    ts: T0 + offsetSeconds * 1000,
    source: 'nginx',
    kind: 'http',
    ip: '198.51.100.9',
    method: 'GET',
    path: '/',
    status: 200,
    bytes: 100,
    raw: 'synthetic',
    line: offsetSeconds,
    ...overrides,
  };
}

describe('rule engine', () => {
  it('fires a password spray when six accounts fail from one address', () => {
    const events = ['a', 'b', 'c', 'd', 'e', 'f'].map((user, i) => auth(i * 30, { user }));
    const { alerts } = runRules(events);
    expect(alerts.map((a) => a.ruleId)).toContain('LS-02');
  });

  it('does not fire the spray rule on five accounts', () => {
    const events = ['a', 'b', 'c', 'd', 'e'].map((user, i) => auth(i * 30, { user }));
    const { alerts } = runRules(events);
    expect(alerts.map((a) => a.ruleId)).not.toContain('LS-02');
  });

  it('needs fifteen failed SSH passwords inside five minutes', () => {
    const fourteen = Array.from({ length: 14 }, (_, i) => ssh(i * 10));
    expect(runRules(fourteen).counts['LS-05']).toBe(0);

    const fifteen = Array.from({ length: 15 }, (_, i) => ssh(i * 10));
    const { alerts } = runRules(fifteen);
    expect(alerts.filter((a) => a.ruleId === 'LS-05')).toHaveLength(1);
    expect(alerts[0].evidence).toHaveLength(15);
  });

  it('fires once per burst rather than once per event', () => {
    const burst = Array.from({ length: 45 }, (_, i) => ssh(i * 5));
    expect(runRules(burst).counts['LS-05']).toBe(3);
  });

  it('treats a 576 km hop in 11 minutes as impossible travel', () => {
    const events = [
      auth(0, { result: 'success', city: 'Berlin', lat: 52.52, lon: 13.4 }),
      auth(660, { result: 'success', city: 'Amsterdam', lat: 52.37, lon: 4.9 }),
    ];
    const { alerts } = runRules(events);
    expect(alerts.map((a) => a.ruleId)).toContain('LS-04');
  });

  it('does not flag a long-haul flight that took eight hours', () => {
    const events = [
      auth(0, { result: 'success', city: 'Berlin', lat: 52.52, lon: 13.4 }),
      auth(8 * 3600, { result: 'success', city: 'Cairo', lat: 30.04, lon: 31.24 }),
    ];
    expect(runRules(events).counts['LS-04']).toBe(0);
  });

  it('reads an encoded payload as the attack it is', () => {
    const events = [http(0, { path: "/product?id=1%20OR%201=1" })];
    const { alerts } = runRules(events);
    expect(alerts[0]?.ruleId).toBe('LS-06');
    expect(alerts[0]?.metrics.pattern).toBe('tautology');
  });

  it('flags a role change at 02:38 and not one at 11:24', () => {
    const night = Date.UTC(2026, 11, 17, 2, 38, 0);
    const day = Date.UTC(2026, 11, 17, 11, 24, 0);
    const events = [
      { ...auth(0), id: 'n', ts: night, kind: 'role_change' as const, result: 'success' as const, role: 'payment-approver' },
      { ...auth(0), id: 'd', ts: day, kind: 'role_change' as const, result: 'success' as const, role: 'expense-approver' },
    ];
    const { alerts } = runRules(events);
    expect(alerts.filter((a) => a.ruleId === 'LS-09')).toHaveLength(1);
    expect(alerts.find((a) => a.ruleId === 'LS-09')?.ts).toBe(night);
  });
});
