import { findHostMatch, hostMatches, isIpLiteral, normalizeDomainPattern, normalizeHost, sameSiteHost } from './match';
import { findSensitive } from './sensitive';
import type { Policy, RequestInfo, Verdict } from './types';

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Headers the browser sets itself; they never carry agent or page secrets. */
const BROWSER_HEADERS = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'cache-control',
  'connection',
  'content-length',
  'content-type',
  'host',
  'origin',
  'pragma',
  'priority',
  'referer',
  'upgrade-insecure-requests',
  'user-agent',
]);

function originHost(origin: string | null | undefined): string | undefined {
  if (!origin || origin === 'null') return undefined;
  try {
    const u = new URL(origin);
    return /^https?:$/.test(u.protocol) ? normalizeHost(u.hostname) : undefined;
  } catch {
    return undefined;
  }
}

/** Header names that `strip_auth_on_untrusted` would remove for this host. */
export function headersToStrip(policy: Policy, host: string, headers: Record<string, string> | undefined): string[] {
  if (!policy.stripAuthOnUntrusted || !headers) return [];
  if (findHostMatch(host, policy.trustedAuthDomains)) return [];
  return Object.keys(headers).filter((name) => policy.stripHeaders.includes(name.toLowerCase()));
}

function withStrip(verdict: Verdict, strip: string[]): Verdict {
  return strip.length ? { ...verdict, stripHeaders: strip } : verdict;
}

/**
 * Evaluate one request against the policy. Rules run in a fixed order and the
 * first block wins:
 *
 * 1. blocked_domains
 * 2. raw IP addresses (unless the exact IP is in allowed_domains)
 * 3. allowed_domains (when the list is non-empty)
 * 4. protected_actions (block or confirm)
 * 5. cross-origin exfiltration of secrets
 * 6. strip_auth_on_untrusted (never blocks; removes headers)
 */
export function evaluateRequest(policy: Policy, req: RequestInfo): Verdict {
  let url: URL;
  try {
    url = new URL(req.url);
  } catch {
    return { decision: 'allow', reason: 'not an absolute URL' };
  }
  if (!/^(https?|wss?):$/.test(url.protocol)) {
    return { decision: 'allow', reason: `${url.protocol} URLs are not network requests` };
  }
  const host = normalizeHost(url.hostname);
  const method = (req.method || 'GET').toUpperCase();

  const blocked = findHostMatch(host, policy.blockedDomains);
  if (blocked) {
    return { decision: 'block', rule: 'blocked_domains', matched: blocked, reason: `${host} is on the blocked_domains list` };
  }

  if (policy.blockRawIpAddresses && isIpLiteral(host)) {
    const exact = policy.allowedDomains.find((d) => normalizeDomainPattern(d) === host);
    if (!exact) {
      return { decision: 'block', rule: 'raw_ip_address', matched: host, reason: `requests to raw IP addresses are blocked (${host})` };
    }
  }

  if (policy.allowedDomains.length && !findHostMatch(host, policy.allowedDomains)) {
    return { decision: 'block', rule: 'allowed_domains', matched: host, reason: `${host} is not in allowed_domains` };
  }

  const strip = headersToStrip(policy, host, req.headers);
  const target = `${url.pathname}${url.search}`;
  const action = policy.protectedActions.find(
    (a) => (a.method === '*' || a.method === method) && a.regex.test(a.matchFullUrl ? url.href : target),
  );
  if (action) {
    return withStrip(
      {
        decision: action.action,
        rule: 'protected_actions',
        matched: action.raw,
        reason: `${method} ${target} matches protected action "${action.raw}"`,
      },
      strip,
    );
  }

  const pageHost = originHost(req.pageOrigin);
  if (
    policy.blockCrossOriginExfiltration &&
    pageHost &&
    !sameSiteHost(pageHost, host) &&
    !findHostMatch(host, policy.trustedAuthDomains)
  ) {
    const parts: Array<{ location: string; text: string | undefined }> = [{ location: 'query string', text: url.search.slice(1) }];
    if (MUTATING.has(method)) parts.push({ location: 'request body', text: req.postData });
    for (const [name, value] of Object.entries(req.headers ?? {})) {
      const lower = name.toLowerCase();
      if (BROWSER_HEADERS.has(lower) || lower.startsWith('sec-') || strip.includes(name)) continue;
      parts.push({ location: `${name} header`, text: value });
    }
    const hit = findSensitive(parts, policy.sensitivePatterns);
    if (hit) {
      return {
        decision: 'block',
        rule: 'cross_origin_exfiltration',
        matched: hit.pattern,
        reason: `${hit.pattern} in ${hit.location} sent from ${req.pageOrigin} to cross-origin ${host}`,
        detail: hit.sample,
      };
    }
  }

  if (strip.length) {
    return {
      decision: 'allow',
      rule: 'strip_auth_on_untrusted',
      reason: `${host} is not in trusted_auth_domains; removing ${strip.join(', ')}`,
      stripHeaders: strip,
    };
  }
  return { decision: 'allow', reason: 'no rule matched' };
}

/** Convenience for tests and the `check` command: is `host` allowed at all? */
export function isHostAllowed(policy: Policy, host: string): boolean {
  if (findHostMatch(host, policy.blockedDomains)) return false;
  if (!policy.allowedDomains.length) return true;
  return policy.allowedDomains.some((d) => hostMatches(host, d));
}
