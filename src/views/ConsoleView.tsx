import { useEffect, useMemo, useRef, useState } from 'react';
import { DaySpectrum, Empty, SeverityTag, type SpectrumMarker } from '../components/Bits';
import type { LoadedDay } from '../lib/corpus';
import { clock, num, span } from '../lib/format';
import { describe, lookup } from '../lib/reputation';
import { RULES, RULE_BY_ID } from '../lib/rules';
import type { Alert, Severity } from '../lib/types';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];

/** One row per rule and entity. Six bursts of the same brute force are one thing to look at. */
interface AlertGroup {
  key: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  entity: string;
  alerts: Alert[];
  firstTs: number;
  lastTs: number;
  eventCount: number;
}

function groupAlerts(alerts: Alert[]): AlertGroup[] {
  const map = new Map<string, AlertGroup>();
  for (const alert of alerts) {
    const key = `${alert.ruleId}\u0000${alert.entity.value}`;
    const existing = map.get(key);
    if (existing) {
      existing.alerts.push(alert);
      existing.lastTs = Math.max(existing.lastTs, alert.lastTs);
      existing.eventCount += alert.evidence.length;
    } else {
      map.set(key, {
        key,
        ruleId: alert.ruleId,
        ruleName: alert.ruleName,
        severity: alert.severity,
        entity: alert.entity.value,
        alerts: [alert],
        firstTs: alert.ts,
        lastTs: alert.lastTs,
        eventCount: alert.evidence.length,
      });
    }
  }
  return [...map.values()].sort((a, b) => a.firstTs - b.firstTs);
}

export default function ConsoleView({
  day,
  selectedAlert,
  onSelect,
  onOpenIncident,
}: {
  day: LoadedDay;
  selectedAlert: string | null;
  onSelect: (id: string) => void;
  onOpenIncident: (alertId: string) => void;
}) {
  const [severityFilter, setSeverityFilter] = useState<Set<Severity>>(new Set(SEVERITIES));
  const [ruleFilter, setRuleFilter] = useState<Set<string>>(new Set());
  const [cursor, setCursor] = useState<number | null>(null);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(900);
  const [shown, setShown] = useState(0);

  useEffect(() => {
    const target = day.alerts.length;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      setShown(target);
      return;
    }
    let frame = 0;
    const started = performance.now();
    const step = (now: number) => {
      const progress = Math.min(1, (now - started) / 520);
      setShown(Math.round(target * progress));
      if (progress < 1) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [day.alerts.length]);
  const timer = useRef<number | null>(null);

  const start = day.events[0]?.ts ?? 0;
  const end = day.events[day.events.length - 1]?.ts ?? start + 60_000;

  useEffect(() => {
    if (!playing) {
      if (timer.current !== null) window.clearInterval(timer.current);
      timer.current = null;
      return;
    }
    timer.current = window.setInterval(() => {
      setCursor((current) => {
        const next = (current ?? start) + speed * 100;
        if (next >= end) {
          setPlaying(false);
          return end;
        }
        return next;
      });
    }, 100);
    return () => {
      if (timer.current !== null) window.clearInterval(timer.current);
    };
  }, [playing, speed, start, end]);

  const visible = useMemo(
    () =>
      day.alerts.filter((alert) => {
        if (cursor !== null && alert.ts > cursor) return false;
        if (!severityFilter.has(alert.severity)) return false;
        if (ruleFilter.size > 0 && !ruleFilter.has(alert.ruleId)) return false;
        return true;
      }),
    [day.alerts, cursor, severityFilter, ruleFilter],
  );

  const groups = useMemo(() => groupAlerts(visible), [visible]);

  const selected: AlertGroup | null = useMemo(() => {
    if (groups.length === 0) return null;
    return groups.find((group) => group.alerts.some((alert) => alert.id === selectedAlert)) ?? groups[0];
  }, [groups, selectedAlert]);

  const eventsById = useMemo(() => new Map(day.events.map((event) => [event.id, event])), [day.events]);
  const evidence = useMemo(() => {
    if (!selected) return [];
    const ids = [...new Set(selected.alerts.flatMap((alert) => alert.evidence))];
    return ids.map((id) => eventsById.get(id)).filter((event) => event !== undefined);
  }, [selected, eventsById]);

  const reputationIp = useMemo(() => {
    if (!selected) return null;
    const fromAlert = selected.alerts
      .flatMap((alert) => [alert.entity, alert.secondary])
      .find((entity) => entity?.type === 'ip');
    if (fromAlert) return fromAlert.value;
    return evidence.find((event) => event.ip)?.ip ?? null;
  }, [selected, evidence]);

  const reputation = reputationIp ? lookup(day.reputation, reputationIp) : null;

  const markers: SpectrumMarker[] = useMemo(() => {
    const byCampaign = day.groundTruth.labels_by_campaign;
    const firstTs = (ids: string[]) =>
      ids.reduce((min, id) => {
        const event = eventsById.get(id);
        return event && event.ts < min ? event.ts : min;
      }, Number.POSITIVE_INFINITY);
    return day.groundTruth.campaigns
      .map((campaign) => {
        const ids = byCampaign[campaign.id] ?? [];
        const alert = day.alerts.find((item) => item.evidence.some((id) => ids.includes(id)));
        const ts = firstTs(ids);
        if (!Number.isFinite(ts)) return null;
        const rule = alert ? RULE_BY_ID[alert.ruleId] : null;
        return {
          id: campaign.id,
          ts,
          severity: (alert?.severity ?? 'low') as SpectrumMarker['severity'],
          label: `${campaign.id} ${rule ? rule.id : 'model'}`,
        };
      })
      .filter((marker): marker is SpectrumMarker => marker !== null);
  }, [day.groundTruth, day.alerts, eventsById]);

  const caught = day.results.rules.campaign_level.caught;
  const planted = day.results.rules.campaign_level.total;
  const withoutGroundTruth = day.alerts.filter(
    (alert) => !alert.evidence.some((id) => day.groundTruth.attack_event_ids.includes(id)),
  ).length;

  function moveSelection(delta: number) {
    if (groups.length === 0) return;
    const current = groups.findIndex((group) => group.key === selected?.key);
    const next = groups[Math.min(groups.length - 1, Math.max(0, current + delta))];
    if (next) onSelect(next.alerts[0].id);
  }

  function toggleRule(id: string) {
    setRuleFilter((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <div className="view console">
      <section className="hero">
        <div className="hero-figure">
          <span className="hero-number">{shown}</span>
          <span className="hero-label">alerts</span>
        </div>
        <div className="hero-body">
          <p className="hero-line">
            out of <strong>{num(day.events.length)}</strong> events, in <strong>{day.incidents.length}</strong> cases,
            over one day at Ashgrove.
          </p>
          <p className="hero-sub">
            Identity, SSH and web logs, parsed in this tab. {day.results.rules.fired_rules} of 10 rules fired;{' '}
            {caught}/{planted} planted campaigns were found, and {withoutGroundTruth} alert has no planted event behind
            it.
          </p>
        </div>
        <div className="hero-actions replay">
          <button
            type="button"
            className={`button${playing ? ' is-on' : ''}`}
            onClick={() => {
              if (cursor === null) setCursor(start);
              setPlaying(!playing);
            }}
          >
            {playing ? 'Pause' : cursor === null ? 'Replay day' : 'Resume'}
          </button>
          <button
            type="button"
            className="button ghost"
            onClick={() => {
              setPlaying(false);
              setCursor(null);
            }}
            disabled={cursor === null}
          >
            Full day
          </button>
          <label className="speed">
            speed
            <select value={speed} onChange={(event) => setSpeed(Number(event.target.value))}>
              <option value={300}>5 min/s</option>
              <option value={900}>15 min/s</option>
              <option value={2400}>40 min/s</option>
            </select>
          </label>
          <span className="mono faint">{cursor === null ? 'clock idle' : `${clock(cursor)} UTC`}</span>
        </div>
      </section>

      <DaySpectrum
        events={day.events}
        alerts={day.alerts}
        markers={markers}
        start={start}
        cursor={cursor}
      />

      <div className="console-grid">
        <aside className="facets">
          <p className="panel-label">
            Filters
            <span>
              {visible.length}/{day.alerts.length}
            </span>
          </p>
          <div className="facet-body">
            {SEVERITIES.map((severity) => {
              const count = day.alerts.filter((alert) => alert.severity === severity).length;
              return (
                <label key={severity} className="facet-row">
                  <input
                    type="checkbox"
                    checked={severityFilter.has(severity)}
                    onChange={() => {
                      setSeverityFilter((current) => {
                        const next = new Set(current);
                        if (next.has(severity)) next.delete(severity);
                        else next.add(severity);
                        return next;
                      });
                    }}
                  />
                  <SeverityTag severity={severity} />
                  <span className="facet-count">{count}</span>
                </label>
              );
            })}

            <p className="facet-title">Rules · click to filter</p>
            {RULES.map((rule) => {
              const count = day.counts[rule.id] ?? 0;
              return (
                <button
                  key={rule.id}
                  type="button"
                  className={`rule-chip${ruleFilter.has(rule.id) ? ' is-on' : ''}${count === 0 ? ' is-quiet' : ''}`}
                  onClick={() => toggleRule(rule.id)}
                  title={rule.logic}
                >
                  <span className="mono">{rule.id}</span>
                  <span className="rule-chip-name">{rule.name}</span>
                  <span className="facet-count">{count}</span>
                </button>
              );
            })}
            <p className="facet-note">
              LS-01 never fired: nobody guessed at one account eight times from one address. A rule that stays quiet is
              still a rule you can read.
            </p>
          </div>
        </aside>

        <section
          className="ledger"
          onKeyDown={(event) => {
            if (event.key === 'ArrowDown' || event.key === 'j') {
              event.preventDefault();
              moveSelection(1);
            }
            if (event.key === 'ArrowUp' || event.key === 'k') {
              event.preventDefault();
              moveSelection(-1);
            }
          }}
        >
          <p className="panel-label">
            Alerts
            <span>
              {groups.length} rows · {visible.length} alerts · ↑↓ moves
            </span>
          </p>
          {groups.length === 0 ? (
            <Empty
              title="Nothing matches those filters."
              hint="The day produced twenty-two alerts. Clearing the rule chips usually finds them."
            />
          ) : (
            <table className="ledger-table">
              <thead>
                <tr>
                  <th className="col-time">time</th>
                  <th>rule</th>
                  <th>entity</th>
                  <th>what happened</th>
                  <th className="col-num">events</th>
                  <th className="col-mitre">mitre</th>
                </tr>
              </thead>
              <tbody>
                {groups.map((group) => (
                  <tr
                    key={group.key}
                    className={`ledger-row sev-row-${group.severity}${selected?.key === group.key ? ' is-selected' : ''}`}
                    onClick={() => onSelect(group.alerts[0].id)}
                    tabIndex={0}
                    role="button"
                    aria-pressed={selected?.key === group.key}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault();
                        onSelect(group.alerts[0].id);
                      }
                    }}
                  >
                    <td className="col-time mono">
                      {clock(group.firstTs)}
                      {group.alerts.length > 1 ? <span className="bursts">{group.alerts.length} bursts</span> : null}
                    </td>
                    <td>
                      <span className="rule-id">{group.ruleId}</span>
                      <span className="rule-name">{group.ruleName}</span>
                    </td>
                    <td className="mono">{group.entity}</td>
                    <td className="summary">{group.alerts[0].summary}</td>
                    <td className="col-num mono">{group.eventCount}</td>
                    <td className="col-mitre mono faint">{group.alerts[0].mitre.join(' ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>

        <aside className="detail">
          <p className="panel-label">
            Detail
            <span>{selected ? selected.ruleId : '—'}</span>
          </p>
          {selected === null ? (
            <Empty
              title="Pick an alert."
              hint="Each row keeps the event ids it fired on, so the panel shows raw lines rather than a retelling."
            />
          ) : (
            <div className="detail-body">
              <div className="detail-head">
                <SeverityTag severity={selected.severity} />
                <span className="mono faint">
                  {clock(selected.firstTs)}–{clock(selected.lastTs)} · {span(selected.firstTs, selected.lastTs)}
                </span>
              </div>
              <h2>{selected.ruleName}</h2>
              <p className="detail-summary">
                {selected.alerts.length > 1
                  ? `${selected.alerts.length} separate bursts from ${selected.entity}, ${selected.eventCount} events in total. First one: ${selected.alerts[0].summary}`
                  : selected.alerts[0].summary}
              </p>

              <dl className="metrics">
                {Object.entries(selected.alerts[0].metrics).map(([key, value]) => (
                  <div key={key}>
                    <dt>{key.replace(/_/g, ' ')}</dt>
                    <dd className="mono">{String(value)}</dd>
                  </div>
                ))}
                {selected.alerts.length > 1 ? (
                  <div>
                    <dt>bursts</dt>
                    <dd className="mono">{selected.alerts.length}</dd>
                  </div>
                ) : null}
              </dl>

              <div className="reputation">
                <p className="facet-title">Reputation · {reputationIp ?? 'no address'}</p>
                <p className={reputation?.listed ? 'rep-listed' : 'dim'}>{describe(reputation)}</p>
                <p className="facet-note">
                  A committed snapshot, not a live lookup. Two of the attackers are not in it, and one address that is
                  listed belongs to an employee on a proxy.
                </p>
              </div>

              <p className="facet-title">Evidence · {evidence.length} lines</p>
              <ul className="evidence">
                {evidence.slice(0, 8).map((event) => (
                  <li key={event.id}>
                    <span className="mono faint">
                      {clock(event.ts)} {event.source}
                    </span>
                    <code>{event.raw.length > 190 ? `${event.raw.slice(0, 190)}…` : event.raw}</code>
                  </li>
                ))}
              </ul>
              {evidence.length > 8 ? (
                <p className="facet-note">First eight of {evidence.length} lines. All of them are in Events.</p>
              ) : null}

              <button type="button" className="button wide" onClick={() => onOpenIncident(selected.alerts[0].id)}>
                Open case
              </button>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
