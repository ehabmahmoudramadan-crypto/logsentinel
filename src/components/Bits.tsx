import { useMemo } from 'react';
import { num } from '../lib/format';
import type { Alert, SentinelEvent, Severity } from '../lib/types';

export function SeverityTag({ severity }: { severity: Severity }) {
  return <span className={`sev sev-${severity}`}>{severity}</span>;
}

export function Stat({ value, label, note }: { value: string; label: string; note?: string }) {
  return (
    <div className="stat">
      <span className="stat-value">{value}</span>
      <span className="stat-label">{label}</span>
      {note ? <span className="stat-note">{note}</span> : null}
    </div>
  );
}

export function Empty({ title, hint }: { title: string; hint: string }) {
  return (
    <div className="empty">
      <p className="empty-title">{title}</p>
      <p className="empty-hint">{hint}</p>
    </div>
  );
}

const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };
const BIN_MS = 5 * 60_000;
const BINS = 288;

/** The day as a timeline: everything that arrived, and what fired on it. */
export function Histogram({
  events,
  alerts,
  start,
  cursor,
}: {
  events: SentinelEvent[];
  alerts: Alert[];
  start: number;
  cursor: number | null;
}) {
  const { volume, fired, peak } = useMemo(() => {
    const volume = new Array<number>(BINS).fill(0);
    const fired = new Array<Severity | null>(BINS).fill(null);
    for (const event of events) {
      const bin = Math.min(BINS - 1, Math.max(0, Math.floor((event.ts - start) / BIN_MS)));
      volume[bin] += 1;
    }
    for (const alert of alerts) {
      const bin = Math.min(BINS - 1, Math.max(0, Math.floor((alert.ts - start) / BIN_MS)));
      const current = fired[bin];
      if (current === null || SEVERITY_RANK[alert.severity] > SEVERITY_RANK[current]) fired[bin] = alert.severity;
    }
    return { volume, fired, peak: Math.max(1, ...volume) };
  }, [events, alerts, start]);

  const width = 960;
  const height = 54;
  const barWidth = width / BINS;

  return (
    <figure className="histogram">
      <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" role="img" aria-label="Event volume and alerts across the day">
        <line x1={0} x2={width} y1={height - 1} y2={height - 1} className="grid-line" />
        {volume.map((count, i) => {
          // square-rooted so a quiet hour stays visible next to a burst
          const h = Math.sqrt(count / peak) * (height - 12);
          return (
            <rect
              key={i}
              x={i * barWidth + 0.3}
              y={height - h}
              width={Math.max(0.7, barWidth - 0.7)}
              height={h}
              className="volume-bar"
            />
          );
        })}
        {fired.map((severity, i) =>
          severity ? (
            <rect
              key={`a-${i}`}
              x={i * barWidth}
              y={0}
              width={Math.max(1.6, barWidth)}
              height={5}
              className={`alert-tick sev-fill-${severity}`}
            />
          ) : null,
        )}
        {cursor !== null ? (
          <line
            x1={((cursor - start) / (BINS * BIN_MS)) * width}
            x2={((cursor - start) / (BINS * BIN_MS)) * width}
            y1={0}
            y2={height}
            className="cursor-line"
          />
        ) : null}
      </svg>
      <div className="histogram-axis">
        {[0, 6, 12, 18, 24].map((hour) => (
          <span key={hour}>{String(hour).padStart(2, '0')}:00</span>
        ))}
      </div>
      <figcaption>
        {num(events.length)} events in five-minute bins, height square-rooted so a quiet hour stays visible. The strip
        along the top is what the rules fired on.
      </figcaption>
    </figure>
  );
}

export function MiniBar({ value, max }: { value: number; max: number }) {
  const width = Math.max(2, Math.round((value / max) * 100));
  return (
    <span className="mini-bar" aria-hidden>
      <span style={{ width: `${width}%` }} />
    </span>
  );
}
