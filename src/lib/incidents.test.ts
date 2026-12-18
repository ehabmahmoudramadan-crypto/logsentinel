import { describe, expect, it } from 'vitest';
import { buildIncidents, nextStepsFor } from './incidents';
import type { Alert } from './types';

function alert(id: string, ruleId: string, ip: string, offsetMinutes: number): Alert {
  const ts = Date.UTC(2026, 11, 17, 9, 0, 0) + offsetMinutes * 60_000;
  return {
    id,
    ruleId,
    ruleName: ruleId,
    severity: ruleId === 'LS-03' ? 'critical' : 'high',
    ts,
    lastTs: ts,
    entity: { type: 'ip', value: ip },
    summary: 'synthetic',
    mitre: ['T1110'],
    evidence: [`e-${id}`],
    metrics: {},
  };
}

describe('cases', () => {
  it('groups alerts that share an address inside the window', () => {
    const incidents = buildIncidents([
      alert('a', 'LS-02', '203.0.113.10', 0),
      alert('b', 'LS-03', '203.0.113.10', 12),
    ]);
    expect(incidents).toHaveLength(1);
    expect(incidents[0].severity).toBe('critical');
    expect(incidents[0].eventIds).toHaveLength(2);
  });

  it('keeps unrelated addresses apart', () => {
    const incidents = buildIncidents([
      alert('a', 'LS-02', '203.0.113.10', 0),
      alert('b', 'LS-05', '198.51.100.4', 1),
    ]);
    expect(incidents).toHaveLength(2);
  });

  it('does not merge the same address two hours later', () => {
    const incidents = buildIncidents([
      alert('a', 'LS-02', '203.0.113.10', 0),
      alert('b', 'LS-02', '203.0.113.10', 120),
    ]);
    expect(incidents).toHaveLength(2);
  });

  it('offers a next step per rule in the case, without duplicates', () => {
    const incidents = buildIncidents([
      alert('a', 'LS-02', '203.0.113.10', 0),
      alert('b', 'LS-02', '203.0.113.10', 3),
    ]);
    expect(nextStepsFor(incidents[0])).toHaveLength(1);
  });
});
