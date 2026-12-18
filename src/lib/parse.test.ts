import { describe, expect, it } from 'vitest';
import { parseAuthLine, parseNginxLine, parseSshdLine, parseSource } from './parse';

describe('parsers', () => {
  it('reads an identity provider line into a normalised event', () => {
    const raw = '{"ts":"2026-12-17T08:41:09Z","event":"login","result":"failure","user":"m.alvarez","ip":"203.0.113.61","geo":{"city":"Sofia","country":"BG","lat":42.7,"lon":23.32},"ua":"python-requests/2.31.0","mfa":"none","service":"sso","session":null}';
    const event = parseAuthLine(raw, 'idp-0001', 1);
    expect(event.kind).toBe('auth');
    expect(event.result).toBe('failure');
    expect(event.user).toBe('m.alvarez');
    expect(event.city).toBe('Sofia');
    expect(event.ts).toBe(Date.parse('2026-12-17T08:41:09Z'));
  });

  it('reads an sshd failure and keeps the host', () => {
    const raw = 'Dec 17 03:12:04 auth-01 sshd[24000]: Failed password for invalid user root from 203.0.113.44 port 51000 ssh2';
    const event = parseSshdLine(raw, 'sshd-0001', 1);
    expect(event.host).toBe('auth-01');
    expect(event.user).toBe('root');
    expect(event.ip).toBe('203.0.113.44');
    expect(event.result).toBe('failure');
    expect(event.ts).toBe(Date.UTC(2026, 11, 17, 3, 12, 4));
  });

  it('reads an accepted publickey line', () => {
    const raw = 'Dec 17 09:51:00 db-01 sshd[4412]: Accepted publickey for m.kovac from 192.0.2.31 port 52144 ssh2: ED25519 SHA256:KKK';
    const event = parseSshdLine(raw, 'sshd-0002', 2);
    expect(event.result).toBe('success');
    expect(event.user).toBe('m.kovac');
  });

  it('reads a combined-format request with its size and status', () => {
    const raw = '203.0.113.77 - - [17/Dec/2026:14:05:11 +0000] "GET /product?id=1 HTTP/1.1" 500 512 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)" rt=0.412';
    const event = parseNginxLine(raw, 'web-0001', 1);
    expect(event.status).toBe(500);
    expect(event.bytes).toBe(512);
    expect(event.rt).toBe(0.412);
    expect(event.ts).toBe(Date.UTC(2026, 11, 17, 14, 5, 11));
  });

  it('reports a truncated line instead of dropping it silently', () => {
    const text = [
      '203.0.113.61 - - [17/Dec/2026:08:44:12 +0000] "GET /api/v1/rates HTTP/1.1" 200',
      '192.0.2.5 - - [17/Dec/2026:00:03:00 +0000] "GET /health HTTP/1.1" 200 62 "-" "kube-probe/1.29" rt=0.004',
    ].join('\n');
    const { events, issues } = parseSource(text, 'nginx', 'nginx-access.log');
    expect(events).toHaveLength(1);
    expect(issues).toHaveLength(1);
    expect(issues[0].line).toBe(1);
    expect(issues[0].reason).toMatch(/combined-format/);
  });

  it('numbers events per source so ids line up with the ground truth', () => {
    const text = [
      'Dec 17 03:12:04 auth-01 sshd[1]: Failed password for root from 203.0.113.44 port 1 ssh2',
      'garbage that will not parse',
      'Dec 17 03:12:05 auth-01 sshd[2]: Failed password for admin from 203.0.113.44 port 2 ssh2',
    ].join('\n');
    const { events } = parseSource(text, 'sshd', 'sshd.log');
    expect(events.map((e) => e.id)).toEqual(['sshd-0001', 'sshd-0002']);
  });
});
