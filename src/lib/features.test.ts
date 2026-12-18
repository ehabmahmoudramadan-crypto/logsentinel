import { describe, expect, it } from 'vitest';
import { computeFeatures, scoreRow, type LinearModel } from './features';
import type { SentinelEvent } from './types';

const T0 = Date.UTC(2026, 11, 17, 8, 0, 0);

function fail(offsetSeconds: number, ip = '203.0.113.10'): SentinelEvent {
  return {
    id: `idp-${offsetSeconds}`,
    ts: T0 + offsetSeconds * 1000,
    source: 'idp',
    kind: 'auth',
    user: 'a.user',
    ip,
    result: 'failure',
    raw: 'synthetic',
    line: offsetSeconds,
  };
}

describe('features', () => {
  it('counts only what happened before the event', () => {
    const rows = computeFeatures([fail(0), fail(30), fail(60)], null);
    const index = rows[0].features.indexOf(0) >= 0 ? 3 : 3;
    expect(rows[0].features[index]).toBe(0);
    expect(rows[1].features[index]).toBe(1);
    expect(rows[2].features[index]).toBe(2);
  });

  it('counts distinct accounts, not attempts', () => {
    const rows = computeFeatures(
      [
        fail(0),
        { ...fail(10), user: 'b.user', id: 'idp-b' },
        { ...fail(20), user: 'b.user', id: 'idp-c' },
      ],
      null,
    );
    expect(rows[2].features[4]).toBe(2);
  });

  it('scores with exported weights and no library', () => {
    const model: LinearModel = {
      featureNames: ['a', 'b'],
      mean: [0, 0],
      scale: [1, 1],
      coef: [1, -1],
      intercept: 0,
      threshold: 0.5,
    };
    expect(scoreRow(model, [2, 0])).toBeGreaterThan(0.5);
    expect(scoreRow(model, [0, 2])).toBeLessThan(0.5);
  });
});
