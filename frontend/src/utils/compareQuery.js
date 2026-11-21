// Query string for the Compare page: `?title=<name>&scans=<ids>&winner=0`.
// The title always comes first and `winner` (when present) last; the scans
// list is kept exactly as written (commas and empty slots such as "1,2,,3"
// stay readable rather than becoming %2C).
export function compareQuery(title, scans, winner) {
  const parts = [];
  const t = String(title || '').trim();
  if (t) parts.push('title=' + encodeURIComponent(t));
  const s = String(scans || '').split(',').map(x => encodeURIComponent(x.trim())).join(',');
  if (s.replace(/,/g, '')) parts.push('scans=' + s);
  if (winner != null && winner !== '') parts.push('winner=' + encodeURIComponent(winner));
  return parts.length ? '?' + parts.join('&') : '';
}
