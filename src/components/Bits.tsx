import { useMemo } from 'react';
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

export interface SpectrumMarker {
  id: string;
  label: string;
  ts: number;
  severity: Severity;
}

/**
 * The day as one strip: every five minutes a column, every alert a solid block.
 * This is the picture an analyst reads before touching a table.
 */
export function DaySpectrum({
  events,
  alerts,
  markers,
  start,
  cursor,
}: {
  events: SentinelEvent[];
  alerts: Alert[];
  markers: SpectrumMarker[];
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

  const width = 1440;
  const height = 132;
  const barWidth = width / BINS;
  const bandTop = 26;

  return (
    <figure className="spectrum">
      <div className="spectrum-markers">
        {markers.map((marker) => (
          <span
            key={marker.id}
            className={`marker sev-text-${marker.severity}`}
            style={{ left: `${((marker.ts - start) / (BINS * BIN_MS)) * 100}%` }}
          >
            <i />
            {marker.label}
          </span>
        ))}
      </div>
      <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" role="img" aria-label="Event volume and alerts across the day">
        <defs>
          <linearGradient id="vol" x1="0" y1="1" x2="0" y2="0">
            <stop offset="0%" stopColor="#2b3a48" />
            <stop offset="100%" stopColor="#4a6577" />
          </linearGradient>
        </defs>
        {[0.25, 0.5, 0.75].map((f) => (
          <line
            key={f}
            x1={0}
            x2={width}
            y1={bandTop + (height - bandTop) * f}
            y2={bandTop + (height - bandTop) * f}
            className="spectrum-grid"
          />
        ))}
        {volume.map((count, i) => {
          const h = Math.sqrt(count / peak) * (height - bandTop - 4);
          return (
            <rect
              key={i}
              x={i * barWidth + 0.3}
              y={height - h}
              width={Math.max(0.8, barWidth - 0.8)}
              height={h}
              className="spectrum-bar"
              style={{ animationDelay: `${Math.round((i / BINS) * 420)}ms` }}
            />
          );
        })}
        {fired.map((severity, i) =>
          severity ? (
            <rect
              key={`a-${i}`}
              x={i * barWidth}
              y={0}
              width={Math.max(2.2, barWidth)}
              height={bandTop - 6}
              className={`spectrum-alert sev-fill-${severity}`}
              style={{ animationDelay: `${Math.round((i / BINS) * 420)}ms` }}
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
      <div className="spectrum-axis">
        {[0, 3, 6, 9, 12, 15, 18, 21, 24].map((hour) => (
          <span key={hour}>{String(hour).padStart(2, '0')}</span>
        ))}
      </div>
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
