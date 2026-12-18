// Address reputation, as a lookup over a committed snapshot. The snapshot in
// public/corpus/ip-reputation.json is fabricated and says so; the backend in
// this repository has the adapter that would query a real feed instead.

export interface ReputationRow {
  org: string;
  asn: string;
  country: string;
  listed: boolean;
  categories: string[];
}

export interface ReputationSnapshot {
  synthetic: boolean;
  note: string;
  addresses: Record<string, ReputationRow>;
}

export function lookup(snapshot: ReputationSnapshot | null, ip: string): ReputationRow | null {
  if (!snapshot) return null;
  return snapshot.addresses[ip] ?? null;
}

export function describe(row: ReputationRow | null): string {
  if (!row) return 'No entry in the snapshot';
  const bits = [row.org, row.asn, row.country];
  if (row.listed) bits.push(`listed: ${row.categories.join(', ') || 'unspecified'}`);
  return bits.join(' · ');
}
