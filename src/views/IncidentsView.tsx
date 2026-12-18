import { useMemo } from 'react';
import { Empty, SeverityTag } from '../components/Bits';
import type { LoadedDay } from '../lib/corpus';
import { clock, num, span } from '../lib/format';
import { eventsOf, nextStepsFor } from '../lib/incidents';

export default function IncidentsView({
  day,
  selectedIncident,
  onSelect,
}: {
  day: LoadedDay;
  selectedIncident: string | null;
  onSelect: (id: string) => void;
}) {
  const incident = useMemo(
    () => day.incidents.find((item) => item.id === selectedIncident) ?? day.incidents[0] ?? null,
    [day.incidents, selectedIncident],
  );
  const timeline = incident ? eventsOf(incident, day.events) : [];
  const steps = incident ? nextStepsFor(incident) : [];

  function exportCase() {
    if (!incident) return;
    const payload = {
      case: incident.id,
      title: incident.title,
      severity: incident.severity,
      first_seen: new Date(incident.firstTs).toISOString(),
      last_seen: new Date(incident.lastTs).toISOString(),
      mitre: incident.mitre,
      entities: incident.entities,
      narrative: incident.narrative,
      alerts: incident.alerts,
      events: timeline.map((event) => ({
        id: event.id,
        ts: new Date(event.ts).toISOString(),
        source: event.source,
        raw: event.raw,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${incident.id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="view incidents">
      <header className="view-head">
        <div>
          <h1>Case files</h1>
          <p className="view-note">
            Alerts that touch the same address or account inside forty-five minutes become one case. That is a
            grouping rule, not a conclusion: the timeline is the evidence, in the order it happened.
          </p>
        </div>
        <div className="case-actions">
          <button type="button" className="button" onClick={exportCase} disabled={!incident}>
            Export case JSON
          </button>
        </div>
      </header>

      <div className="case-grid">
        <aside className="case-list">
          <p className="panel-label">
            Open cases
            <span>{day.incidents.length}</span>
          </p>
          {day.incidents.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`case-item sev-row-${item.severity}${incident?.id === item.id ? ' is-selected' : ''}`}
              onClick={() => onSelect(item.id)}
            >
              <span className="case-item-top">
                <SeverityTag severity={item.severity} />
                <span className="mono faint">{clock(item.firstTs)}</span>
              </span>
              <span className="case-item-title mono">{item.title}</span>
              <span className="case-item-meta">
                {item.alerts.length} alert{item.alerts.length === 1 ? '' : 's'} · {num(item.eventIds.length)} events ·{' '}
                {span(item.firstTs, item.lastTs)}
              </span>
            </button>
          ))}
        </aside>

        {incident === null ? (
          <Empty title="No cases today." hint="Nothing crossed a threshold, which is a result too." />
        ) : (
          <section className="case-detail">
            <div className="case-head">
              <div>
                <p className="mono faint">
                  {incident.id} · {clock(incident.firstTs)}–{clock(incident.lastTs)} UTC ·{' '}
                  {span(incident.firstTs, incident.lastTs)}
                </p>
                <h2>{incident.title}</h2>
              </div>
              <SeverityTag severity={incident.severity} />
            </div>
            <p className="case-narrative">{incident.narrative}</p>

            <div className="case-facts">
              <div>
                <p className="facet-title">Entities</p>
                <ul className="chip-list">
                  {incident.entities.map((entity) => (
                    <li key={`${entity.type}-${entity.value}`} className="mono">
                      <span className="faint">{entity.type}</span> {entity.value}
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <p className="facet-title">Techniques</p>
                <ul className="chip-list">
                  {incident.mitre.map((technique) => (
                    <li key={technique} className="mono">
                      {technique}
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <p className="facet-title">Alerts in this case</p>
                <ul className="chip-list">
                  {incident.alerts.map((alert) => (
                    <li key={alert.id} className="mono">
                      <span className="faint">{clock(alert.ts)}</span> {alert.ruleId} · {alert.evidence.length} events
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <p className="facet-title">Timeline · {timeline.length} events kept by the alerts</p>
            <ol className="timeline">
              {timeline.slice(0, 60).map((event) => (
                <li key={event.id} className="mono">
                  <span className="timeline-time">{clock(event.ts)}</span>
                  <span className="timeline-source faint">{event.source}</span>
                  <span className="timeline-body">
                    {event.user ? `${event.user} ` : ''}
                    {event.ip}
                    {event.status ? ` · ${event.status}` : ''}
                    {event.kind === 'http' ? ` · ${event.method} ${event.path?.slice(0, 90)}` : ''}
                    {event.result ? ` · ${event.result}` : ''}
                  </span>
                </li>
              ))}
            </ol>
            {timeline.length > 60 ? (
              <p className="facet-note">First sixty events shown; the export has all {timeline.length}.</p>
            ) : null}

            <p className="facet-title">Questions this case raises</p>
            <ul className="steps">
              {steps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ul>
            <p className="facet-note">
              These are the questions the evidence puts in front of an analyst. Nothing here runs them: the page has no
              access to your systems.
            </p>
          </section>
        )}
      </div>
    </div>
  );
}
