import { useMemo, useState } from 'react';
import { Empty } from '../components/Bits';
import type { LoadedDay } from '../lib/corpus';
import { bytes, clock, num } from '../lib/format';
import type { SentinelEvent } from '../lib/types';

const SOURCES: { id: 'all' | 'idp' | 'sshd' | 'nginx'; label: string }[] = [
  { id: 'all', label: 'all' },
  { id: 'idp', label: 'identity provider' },
  { id: 'sshd', label: 'sshd' },
  { id: 'nginx', label: 'nginx' },
];

function action(event: SentinelEvent): string {
  if (event.kind === 'http') return `${event.method} ${event.path}`;
  if (event.kind === 'role_change') return `role granted → ${event.role ?? '?'}`;
  if (event.kind === 'mfa') return `MFA challenge (${event.mfa ?? 'push'})`;
  if (event.kind === 'session') return 'session opened or closed';
  if (event.source === 'sshd') return 'SSH sign-in attempt';
  return `sign-in via ${event.service ?? 'sso'}`;
}

export default function EventsView({ day }: { day: LoadedDay }) {
  const [source, setSource] = useState<'all' | 'idp' | 'sshd' | 'nginx'>('all');
  const [query, setQuery] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(true);
  const [open, setOpen] = useState<string | null>(null);

  const flagged = useMemo(() => {
    const set = new Set<string>();
    for (const alert of day.alerts) for (const id of alert.evidence) set.add(id);
    return set;
  }, [day.alerts]);

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return day.events.filter((event) => {
      if (source !== 'all' && event.source !== source) return false;
      if (flaggedOnly && !flagged.has(event.id)) return false;
      if (!needle) return true;
      return (
        event.raw.toLowerCase().includes(needle) ||
        (event.user ?? '').toLowerCase().includes(needle) ||
        event.ip.includes(needle)
      );
    });
  }, [day.events, source, query, flaggedOnly, flagged]);

  const shown = rows.slice(0, 300);
  const threshold = day.model.threshold;

  return (
    <div className="view events">
      <header className="view-head">
        <div>
          <h1>Event stream</h1>
          <p className="view-note">
            Three formats normalised into one shape. {num(day.events.length)} lines became {num(day.events.length)}{' '}
            events; {day.corpus.issues.length} lines did not parse and are listed at the bottom with the reason the
            parser gave. The model column is the exported score for that event, threshold {threshold}.
          </p>
        </div>
      </header>

      <div className="toolbar">
        <div className="segmented">
          {SOURCES.map((item) => (
            <button
              key={item.id}
              type="button"
              className={source === item.id ? 'is-on' : ''}
              onClick={() => setSource(item.id)}
            >
              {item.label}
            </button>
          ))}
        </div>
        <input
          className="search"
          type="search"
          placeholder="address, account, or any text in the raw line"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <label className="toggle">
          <input type="checkbox" checked={flaggedOnly} onChange={() => setFlaggedOnly(!flaggedOnly)} />
          only events an alert used
        </label>
        <span className="mono faint">
          {num(rows.length)} match{rows.length === 1 ? '' : 'es'}
          {rows.length > shown.length ? ` · first ${shown.length}` : ''}
        </span>
      </div>

      {shown.length === 0 ? (
        <Empty
          title="No event matches."
          hint="Try an address from the console, or clear the source filter. The search reads the raw line, so a fragment of a path works."
        />
      ) : (
        <table className="event-table">
          <thead>
            <tr>
              <th className="col-time">time</th>
              <th className="col-source">source</th>
              <th>who</th>
              <th>what</th>
              <th className="col-status">status</th>
              <th className="col-bytes">bytes</th>
              <th className="col-score">model</th>
              <th className="col-flags">rules</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((event) => {
              const score = day.scores.get(event.id) ?? 0;
              const hit = score >= threshold;
              return (
                <>
                  <tr
                    key={event.id}
                    className={`event-row${open === event.id ? ' is-open' : ''}`}
                    onClick={() => setOpen(open === event.id ? null : event.id)}
                    tabIndex={0}
                    role="button"
                    aria-expanded={open === event.id}
                    onKeyDown={(keyEvent) => {
                      if (keyEvent.key === 'Enter' || keyEvent.key === ' ') {
                        keyEvent.preventDefault();
                        setOpen(open === event.id ? null : event.id);
                      }
                    }}
                  >
                    <td className="col-time mono">{clock(event.ts)}</td>
                    <td className="col-source mono faint">
                      {event.source}
                      {event.host ? ` · ${event.host}` : ''}
                    </td>
                    <td className="mono">
                      {event.user ? event.user : <span className="faint">anonymous</span>}
                      <span className="faint"> {event.ip || '—'}</span>
                    </td>
                    <td className="what">{action(event)}</td>
                    <td className="col-status mono">{event.status ?? (event.result ?? '—')}</td>
                    <td className="col-bytes mono">{event.bytes ? bytes(event.bytes) : '—'}</td>
                    <td className="col-score">
                      <span className={`score${hit ? ' is-hit' : ''}`} title={`model score ${score.toFixed(3)}`}>
                        <span style={{ width: `${Math.min(100, score * 100)}%` }} />
                      </span>
                    </td>
                    <td className="col-flags mono faint">
                      {[...new Set(day.alerts.filter((a) => a.evidence.includes(event.id)).map((a) => a.ruleId))].join(' ')}
                    </td>
                  </tr>
                  {open === event.id ? (
                    <tr key={`${event.id}-raw`} className="raw-row">
                      <td colSpan={8}>
                        <div className="raw-grid">
                          <div>
                            <p className="facet-title">
                              raw line · {event.source} line {event.line}
                            </p>
                            <code className="raw">{event.raw}</code>
                          </div>
                          <div>
                            <p className="facet-title">parsed</p>
                            <pre className="parsed">
                              {JSON.stringify(
                                Object.fromEntries(Object.entries(event).filter(([key]) => key !== 'raw')),
                                null,
                                1,
                              )}
                            </pre>
                          </div>
                        </div>
                      </td>
                    </tr>
                  ) : null}
                </>
              );
            })}
          </tbody>
        </table>
      )}

      <section className="rejects">
        <p className="panel-label">
          Rejected lines
          <span>{day.corpus.issues.length}</span>
        </p>
        {day.corpus.issues.length === 0 ? (
          <p className="view-note">Every line parsed. That is unusual enough to be worth saying out loud.</p>
        ) : (
          <ul>
            {day.corpus.issues.map((issue) => (
              <li key={`${issue.file}-${issue.line}`}>
                <span className="mono faint">
                  {issue.file}:{issue.line}
                </span>
                <span className="mono reason">{issue.reason}</span>
                <code>{issue.raw}</code>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
