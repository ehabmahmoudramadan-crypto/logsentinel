// Enough geography to answer one question: could this person have been in both
// places? No external service, no distance API, just the great-circle formula.

export interface Point {
  lat: number;
  lon: number;
}

const EARTH_KM = 6371;

export function haversineKm(a: Point, b: Point): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(b.lat - a.lat);
  const dLon = toRad(b.lon - a.lon);
  const h =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(a.lat)) * Math.cos(toRad(b.lat)) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_KM * Math.asin(Math.sqrt(h));
}

/** Average speed implied by covering `km` in `ms`. */
export function impliedSpeedKmh(km: number, ms: number): number {
  const hours = ms / 3_600_000;
  if (hours <= 0) return Number.POSITIVE_INFINITY;
  return km / hours;
}

export function formatDistance(km: number): string {
  return km >= 100 ? `${Math.round(km).toLocaleString('en-GB')} km` : `${km.toFixed(1)} km`;
}
