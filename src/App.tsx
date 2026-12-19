import { useEffect, useState } from 'react';
import { loadDay, type LoadedDay } from './lib/corpus';
import ConsoleView from './views/ConsoleView';
import EventsView from './views/EventsView';
import IncidentsView from './views/IncidentsView';
import ResearchView from './views/ResearchView';

type View = 'console' | 'events' | 'cases' | 'research';

const VIEW_IDS: View[] = ['console', 'events', 'cases', 'research'];

/** The hash is the address of what you are looking at, so a case can be shared. */
function readHash(): { view: View; caseId: string | null } {
  const raw = window.location.hash.replace(/^#\/?/, '');
  const [first, second] = raw.split('/');
  const view = (VIEW_IDS as string[]).includes(first) ? (first as View) : 'console';
  return { view, caseId: second ? decodeURIComponent(second) : null };
}

const VIEWS: { id: View; label: string }[] = [
  { id: 'console', label: 'Console' },
  { id: 'events', label: 'Events' },
  { id: 'cases', label: 'Cases' },
  { id: 'research', label: 'Research' },
];

export default function App() {
  const initial = readHash();
  const [view, setView] = useState<View>(initial.view);
  const [day, setDay] = useState<LoadedDay | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedAlert, setSelectedAlert] = useState<string | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<string | null>(initial.caseId);

  useEffect(() => {
    const target =
      view === 'cases' && selectedIncident ? `#/cases/${encodeURIComponent(selectedIncident)}` : `#/${view}`;
    if (window.location.hash !== target) window.history.replaceState(null, '', target);
  }, [view, selectedIncident]);

  useEffect(() => {
    function onHashChange() {
      const next = readHash();
      setView(next.view);
      if (next.caseId) setSelectedIncident(next.caseId);
    }
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  useEffect(() => {
    let cancelled = false;
    loadDay()
      .then((loaded) => {
        if (!cancelled) {
          setDay(loaded);
          setSelectedAlert(loaded.alerts[0]?.id ?? null);
        }
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  function openIncidentOf(alertId: string) {
    const incident = day?.incidents.find((inc) => inc.alerts.some((alert) => alert.id === alertId));
    if (incident) {
      setSelectedIncident(incident.id);
      setView('cases');
    }
  }

  const counts: Record<View, string | null> = {
    console: day ? String(day.alerts.length) : null,
    events: day ? day.events.length.toLocaleString('en-GB') : null,
    cases: day ? String(day.incidents.length) : null,
    research: null,
  };

  return (
    <div className="app">
      <header className="appbar">
        <div className="brand">
          <svg viewBox="0 0 16 16" aria-hidden>
            <path d="M8 1.5 2.5 4v4.5c0 3 2.3 5.2 5.5 6 3.2-.8 5.5-3 5.5-6V4z" />
            <path d="M5.5 8h5M8 5.5v5" />
          </svg>
          LogSentinel
          <span className="brand-ver">0.1</span>
        </div>
        <div className="tenant">
          <span className="k">tenant</span>
          {day ? day.manifest.tenant : 'ashgrove-logistics'}
        </div>
        <div className="tenant">
          <span className="k">day</span>
          {day ? day.manifest.day_start.slice(0, 10) : '2026-12-17'} UTC
        </div>
        <div className="spacer" />
        <div className="status">
          <span className={`dot${day ? '' : ' is-idle'}`} />
          {error ? 'corpus failed to load' : day ? 'corpus loaded · engine idle' : 'loading corpus'}
        </div>
        <a className="repo" href="https://github.com/ehabmahmoudramadan-crypto/logsentinel">
          repository
        </a>
      </header>

      <nav className="tabs">
        {VIEWS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`tab${view === item.id ? ' is-active' : ''}`}
            onClick={() => setView(item.id)}
          >
            {item.label}
            {counts[item.id] ? <span className="count">{counts[item.id]}</span> : null}
          </button>
        ))}
        <div className="spacer" />
        <div className="tabs-meta">
          {day ? (
            <>
              <span>{day.events.length.toLocaleString('en-GB')} events</span>
              <span>{day.alerts.length} alerts</span>
              <span>{day.incidents.length} cases</span>
              <span>10 rules</span>
            </>
          ) : (
            <span>reading three sources</span>
          )}
        </div>
      </nav>

      <main className="stage">
        {error ? (
          <div className="boot-error">
            <h1>Corpus did not load</h1>
            <p className="view-note">
              The page reads four files next to <code>index.html</code> and the browser refused one of them.
            </p>
            <pre>{error}</pre>
            <p className="view-note">
              Opening this file straight off disk blocks that read. Serve the folder over HTTP (
              <code>npm run preview</code>) and reload.
            </p>
          </div>
        ) : !day ? (
          <div className="boot">
            <h1>Parsing three log sources</h1>
            <p className="view-note">
              sshd, nginx and the identity provider, then ten rules and the exported model over the result. All of it
              in this tab, on this machine.
            </p>
            <div className="boot-bar" role="progressbar" aria-label="loading the corpus">
              <span />
            </div>
          </div>
        ) : view === 'console' ? (
          <ConsoleView
            day={day}
            selectedAlert={selectedAlert}
            onSelect={setSelectedAlert}
            onOpenIncident={openIncidentOf}
          />
        ) : view === 'events' ? (
          <EventsView day={day} />
        ) : view === 'cases' ? (
          <IncidentsView day={day} selectedIncident={selectedIncident} onSelect={setSelectedIncident} />
        ) : (
          <ResearchView day={day} />
        )}
      </main>

      <footer className="statusbar">
        <span>engine 0.1 · 10 rules · model threshold {day ? day.model.threshold : '—'}</span>
        <span>{day ? `${day.corpus.issues.length} lines rejected` : '—'}</span>
        <span>corpus seed {day ? day.groundTruth.seed : '20261218'}</span>
        <div className="spacer" />
        <span>parsed, scored and rendered in this tab · no server behind it</span>
      </footer>
    </div>
  );
}
