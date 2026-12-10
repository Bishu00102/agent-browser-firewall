/** Hostname, lower-cased, without IPv6 brackets or a trailing dot. */
export function normalizeHost(host: string): string {
  let h = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  return h.replace(/\.$/, '');
}

/**
 * Reduce a policy domain entry to a bare host pattern. Entries may be written
 * as `example.com`, `*.example.com`, `https://example.com:8443/path` or `[::1]`.
 */
export function normalizeDomainPattern(entry: string): string {
  let p = entry.trim().toLowerCase();
  p = p.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  p = p.replace(/[/?#].*$/, '');
  p = p.replace(/^[^@]*@/, '');
  const v6 = /^\[([^\]]+)\](?::\d+)?$/.exec(p);
  if (v6) return v6[1];
  if ((p.match(/:/g) ?? []).length === 1) p = p.replace(/:(\d+|\*)$/, '');
  return p.replace(/\.$/, '');
}

const RE_SPECIAL = /[.+?^${}()|[\]\\]/g;

/** Convert a `*` glob into an anchored RegExp (`*` matches any run of characters). */
export function globToRegExp(glob: string, flags = ''): RegExp {
  const body = glob
    .split('*')
    .map((part) => part.replace(RE_SPECIAL, '\\$&'))
    .join('.*');
  return new RegExp(`^${body}$`, flags);
}

/**
 * Does `host` match a domain pattern?
 *
 * - `example.com` matches exactly that host.
 * - `*.example.com` matches `example.com` and every subdomain.
 * - Other globs (`requestbin.*`, `*-collector.example`) match with `*` spanning dots.
 * - `*` matches everything.
 */
export function hostMatches(host: string, entry: string): boolean {
  const h = normalizeHost(host);
  const p = normalizeDomainPattern(entry);
  if (!p) return false;
  if (p === '*') return true;
  if (p.startsWith('*.') && !p.slice(2).includes('*')) {
    const base = p.slice(2);
    return h === base || h.endsWith(`.${base}`);
  }
  if (!p.includes('*')) return h === p;
  return globToRegExp(p).test(h);
}

/** First entry in `entries` matching `host`, if any. */
export function findHostMatch(host: string, entries: readonly string[]): string | undefined {
  return entries.find((e) => hostMatches(host, e));
}

/** True for IPv4 dotted-quad and IPv6 literals (URL parsers canonicalise other IPv4 forms). */
export function isIpLiteral(host: string): boolean {
  const h = normalizeHost(host);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
  return h.includes(':') && /^[0-9a-f:.]+$/.test(h);
}

/** Both hosts identical, or one a subdomain of the other (app.x.com ↔ x.com). */
export function sameSiteHost(a: string, b: string): boolean {
  const x = normalizeHost(a);
  const y = normalizeHost(b);
  if (x === y) return true;
  if (isIpLiteral(x) || isIpLiteral(y)) return false;
  return x.endsWith(`.${y}`) || y.endsWith(`.${x}`);
}
