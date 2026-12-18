import { clock, span } from './format';
import type { Alert, Incident, SentinelEvent, Severity } from './types';

// Alerts become an incident when they touch the same address or account inside
// the same hour. That is the whole rule: an analyst looking at a queue wants the
// related rows grouped, not a second model guessing at causality.

const MERGE_WINDOW_MS = 45 * 60_000;

const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export const NEXT_STEPS: Record<string, string> = {
  'LS-01': 'Block the address, then confirm the account still has its usual sessions and no new device.',
  'LS-02': 'Treat every account in the spray as touched: check for a success from the same address.',
  'LS-03': 'Revoke the session that succeeded and force a re-authentication. Read what the session did next.',
  'LS-04': 'Confirm with the account owner which country they are in before locking anything.',
  'LS-05': 'Block the address at the edge and check whether any attempt from it ever succeeded.',
  'LS-06': 'Read the application log for the same payload and check whether the request reached the database.',
  'LS-07': 'Rate-limit the address and look for any 200 response inside the wordlist traffic.',
  'LS-08': 'Find out what was in the response bodies and whether that endpoint checks authorisation per record.',
  'LS-09': 'Ask the account owner whether they made the change, out of band, before reversing it.',
  'LS-10': 'Switch the account to number matching, then re-enrol the device with the user present.',
};

function touches(alert: Alert, incident: Incident): boolean {
  return (
    alert.ts - incident.lastTs <= MERGE_WINDOW_MS &&
    incident.entities.some(
      (entity) => entity.value === alert.entity.value || entity.value === alert.secondary?.value,
    )
  );
}

export function buildIncidents(alerts: Alert[]): Incident[] {
  const sorted = [...alerts].sort((a, b) => a.ts - b.ts);
  const incidents: Incident[] = [];

  for (const alert of sorted) {
    const existing = incidents.find((incident) => touches(alert, incident));
    const entities = [alert.entity, ...(alert.secondary ? [alert.secondary] : [])];
    if (existing) {
      existing.alerts.push(alert);
      existing.lastTs = Math.max(existing.lastTs, alert.lastTs);
      existing.eventIds.push(...alert.evidence);
      for (const entity of entities) {
        if (!existing.entities.some((e) => e.value === entity.value)) existing.entities.push(entity);
      }
      for (const technique of alert.mitre) {
        if (!existing.mitre.includes(technique)) existing.mitre.push(technique);
      }
      if (SEVERITY_ORDER[alert.severity] < SEVERITY_ORDER[existing.severity]) existing.severity = alert.severity;
    } else {
      incidents.push({
        id: `INC-${String(incidents.length + 1).padStart(2, '0')}`,
        title: alert.entity.value,
        severity: alert.severity,
        firstTs: alert.ts,
        lastTs: alert.lastTs,
        alerts: [alert],
        eventIds: [...alert.evidence],
        entities,
        mitre: [...alert.mitre],
        narrative: '',
      });
    }
  }

  for (const incident of incidents) {
    incident.eventIds = [...new Set(incident.eventIds)];
    const rules = [...new Set(incident.alerts.map((alert) => alert.ruleId))];
    const accounts = [...new Set(incident.entities.filter((e) => e.type === 'user').map((e) => e.value))];
    const addresses = [...new Set(incident.entities.filter((e) => e.type === 'ip').map((e) => e.value))];
    const parts = [
      `${incident.alerts.length} ${incident.alerts.length === 1 ? 'alert' : 'alerts'} between ${clock(incident.firstTs)} and ${clock(incident.lastTs)} UTC, spanning ${span(incident.firstTs, incident.lastTs)}.`,
      `Rules: ${rules.join(', ')}.`,
    ];
    if (accounts.length) parts.push(`Accounts: ${accounts.join(', ')}.`);
    if (addresses.length) parts.push(`Addresses: ${addresses.join(', ')}.`);
    incident.narrative = parts.join(' ');
    incident.title = `${incident.alerts[0].entity.value} · ${rules.join(' + ')}`;
  }

  incidents.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.firstTs - b.firstTs);
  return incidents;
}

export function nextStepsFor(incident: Incident): string[] {
  const seen = new Set<string>();
  const steps: string[] = [];
  for (const alert of incident.alerts) {
    const step = NEXT_STEPS[alert.ruleId];
    if (step && !seen.has(alert.ruleId)) {
      seen.add(alert.ruleId);
      steps.push(step);
    }
  }
  return steps;
}

export function eventsOf(incident: Incident, events: SentinelEvent[]): SentinelEvent[] {
  const byId = new Map(events.map((event) => [event.id, event]));
  return incident.eventIds
    .map((id) => byId.get(id))
    .filter((event): event is SentinelEvent => event !== undefined)
    .sort((a, b) => a.ts - b.ts);
}
