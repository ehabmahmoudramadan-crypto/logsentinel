import { haversineKm, impliedSpeedKmh } from './geo';
import { lookup, type ReputationSnapshot } from './reputation';
import type { SentinelEvent } from './types';

// One row per event, built only from what a detector could know at that moment:
// the event itself and the ones before it. Nothing here looks forward, because a
// feature that peeks at the future would make the evaluation meaningless.

export const FEATURE_NAMES = [
  'hour_sin',
  'hour_cos',
  'off_hours',
  'ip_fail_5m',
  'ip_accounts_10m',
  'user_fail_15m',
  'user_fail_6h',
  'ip_new_for_user',
  'geo_speed_log',
  'bytes_10m_log',
  'notfound_ratio_2m',
  'mfa_fail_10m',
  'rep_listed',
  'ip_events_5m',
  'ua_scripted',
  'distinct_paths_3m',
] as const;

export interface FeatureRow {
  id: string;
  ts: number;
  features: number[];
}

const MINUTE = 60_000;

/** Clients that are almost never a person with a browser. */
const SCRIPTED_UA = /python-requests|curl\/|wget\/|sqlmap|gobuster|nikto|nmap|masscan|wfuzz|dirbuster|go-http-client|libwww-perl/i;

function trim(list: { ts: number }[], cutoff: number): void {
  let drop = 0;
  while (drop < list.length && list[drop].ts < cutoff) drop += 1;
  if (drop > 0) list.splice(0, drop);
}

export function computeFeatures(
  events: SentinelEvent[],
  reputation: ReputationSnapshot | null,
): FeatureRow[] {
  const failByIp = new Map<string, { ts: number; user?: string }[]>();
  const failByUser = new Map<string, { ts: number }[]>();
  const mfaFailByUser = new Map<string, { ts: number }[]>();
  const seenIpByUser = new Map<string, Set<string>>();
  const lastSuccessByUser = new Map<string, { ts: number; lat: number; lon: number }>();
  const bytesByIp = new Map<string, { ts: number; bytes: number }[]>();
  const reqByIp = new Map<string, { ts: number; status: number }[]>();
  const eventsByIp = new Map<string, number[]>();
  const pathsByIp = new Map<string, { ts: number; path: string }[]>();

  const rows: FeatureRow[] = [];

  for (const event of events) {
    const now = event.ts;
    const ip = event.ip;
    const user = event.user;

    let ipFail5m = 0;
    let ipAccounts10m = 0;
    if (ip) {
      const list = failByIp.get(ip);
      if (list) {
        trim(list, now - 6 * 60 * MINUTE);
        ipFail5m = list.filter((f) => now - f.ts <= 5 * MINUTE).length;
        const accounts = new Set(
          list.filter((f) => now - f.ts <= 10 * MINUTE && f.user).map((f) => f.user as string),
        );
        ipAccounts10m = accounts.size;
      }
    }

    let userFail15m = 0;
    let userFail6h = 0;
    let mfaFail10m = 0;
    if (user) {
      const list = failByUser.get(user);
      if (list) {
        trim(list, now - 6 * 60 * MINUTE - MINUTE);
        userFail15m = list.filter((f) => now - f.ts <= 15 * MINUTE).length;
        userFail6h = list.length;
      }
      const mfaList = mfaFailByUser.get(user);
      if (mfaList) {
        trim(mfaList, now - 15 * MINUTE);
        mfaFail10m = mfaList.filter((f) => now - f.ts <= 10 * MINUTE).length;
      }
    }

    const seen = user ? seenIpByUser.get(user) : undefined;
    const ipNewForUser = seen && ip ? (seen.has(ip) ? 0 : 1) : 0;

    let geoLog = 0;
    const last = user ? lastSuccessByUser.get(user) : undefined;
    if (last && event.lat !== undefined && event.lon !== undefined && now > last.ts) {
      const km = haversineKm({ lat: last.lat, lon: last.lon }, { lat: event.lat, lon: event.lon });
      geoLog = Math.log1p(impliedSpeedKmh(km, now - last.ts));
    }

    let bytesLog = 0;
    let notFoundRatio = 0;
    if (ip) {
      const served = bytesByIp.get(ip);
      if (served) {
        trim(served, now - 11 * MINUTE);
        bytesLog = Math.log1p(served.reduce((sum, s) => sum + s.bytes, 0));
      }
      const reqs = reqByIp.get(ip);
      if (reqs) {
        trim(reqs, now - 3 * MINUTE);
        const window = reqs.filter((r) => now - r.ts <= 2 * MINUTE);
        if (window.length > 0) {
          notFoundRatio = window.filter((r) => r.status === 404 || r.status === 403).length / window.length;
        }
      }
    }

    let ipEvents5m = 0;
    if (ip) {
      const stamps = eventsByIp.get(ip);
      if (stamps) {
        while (stamps.length > 0 && stamps[0] < now - 6 * MINUTE) stamps.shift();
        ipEvents5m = stamps.filter((t) => now - t <= 5 * MINUTE).length;
      }
    }
    let distinctPaths3m = 0;
    if (ip) {
      const paths = pathsByIp.get(ip);
      if (paths) {
        while (paths.length > 0 && paths[0].ts < now - 4 * MINUTE) paths.shift();
        distinctPaths3m = new Set(
          paths.filter((p) => now - p.ts <= 3 * MINUTE).map((p) => p.path),
        ).size;
      }
    }
    const uaScripted = event.ua && SCRIPTED_UA.test(event.ua) ? 1 : 0;

    const rep = ip ? lookup(reputation, ip) : null;
    const hour = new Date(now).getUTCHours() + new Date(now).getUTCMinutes() / 60;
    const angle = (hour / 24) * Math.PI * 2;

    rows.push({
      id: event.id,
      ts: now,
      features: [
        Number(Math.sin(angle).toFixed(4)),
        Number(Math.cos(angle).toFixed(4)),
        hour < 6 || hour >= 22 ? 1 : 0,
        ipFail5m,
        ipAccounts10m,
        userFail15m,
        userFail6h,
        ipNewForUser,
        Number(geoLog.toFixed(4)),
        Number(bytesLog.toFixed(4)),
        Number(notFoundRatio.toFixed(4)),
        mfaFail10m,
        rep && rep.listed ? 1 : 0,
        ipEvents5m,
        uaScripted,
        distinctPaths3m,
      ],
    });

    // fold this event into the running state after its row was built
    if (ip && event.result === 'failure' && (event.kind === 'auth' || event.kind === 'ssh')) {
      const list = failByIp.get(ip) ?? [];
      list.push({ ts: now, user });
      failByIp.set(ip, list);
      if (user) {
        const byUser = failByUser.get(user) ?? [];
        byUser.push({ ts: now });
        failByUser.set(user, byUser);
      }
    }
    if (user && event.kind === 'mfa' && event.result === 'failure') {
      const list = mfaFailByUser.get(user) ?? [];
      list.push({ ts: now });
      mfaFailByUser.set(user, list);
    }
    if (user && ip) {
      const set = seenIpByUser.get(user) ?? new Set<string>();
      set.add(ip);
      seenIpByUser.set(user, set);
    }
    if (user && event.result === 'success' && event.lat !== undefined && event.lon !== undefined) {
      lastSuccessByUser.set(user, { ts: now, lat: event.lat, lon: event.lon });
    }
    if (ip) {
      const stamps = eventsByIp.get(ip) ?? [];
      stamps.push(now);
      eventsByIp.set(ip, stamps);
    }
    if (ip && event.kind === 'http') {
      const paths = pathsByIp.get(ip) ?? [];
      paths.push({ ts: now, path: event.path ?? '' });
      pathsByIp.set(ip, paths);
      const served = bytesByIp.get(ip) ?? [];
      served.push({ ts: now, bytes: event.bytes ?? 0 });
      bytesByIp.set(ip, served);
      const reqs = reqByIp.get(ip) ?? [];
      reqs.push({ ts: now, status: event.status ?? 0 });
      reqByIp.set(ip, reqs);
    }
  }

  return rows;
}

/** A linear model exported from scikit-learn, applied by hand in the browser. */
export interface LinearModel {
  featureNames?: string[];
  feature_names?: string[];
  mean: number[];
  scale: number[];
  coef: number[];
  intercept: number;
  threshold: number;
}

export function scoreRow(model: LinearModel, features: number[]): number {
  let z = model.intercept;
  for (let i = 0; i < features.length; i += 1) {
    const standardized = (features[i] - model.mean[i]) / (model.scale[i] || 1);
    z += standardized * model.coef[i];
  }
  return 1 / (1 + Math.exp(-z));
}
