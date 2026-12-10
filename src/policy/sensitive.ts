import type { SensitivePattern } from './types';

/**
 * Built-in secret detectors used by `block_cross_origin_exfiltration`.
 * They are deliberately specific: each targets a credential format, not
 * arbitrary long strings, to keep false positives on normal traffic low.
 */
export const DEFAULT_SENSITIVE_PATTERNS: SensitivePattern[] = [
  { name: 'bearer token', regex: /\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*/i },
  { name: 'JWT', regex: /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/ },
  { name: 'API secret key (sk-…)', regex: /\bsk-(?:ant-|proj-|live_|test_)?[A-Za-z0-9_-]{16,}/ },
  { name: 'GitHub token', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})/ },
  { name: 'AWS access key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: 'Slack token', regex: /\bxox[abposr]-[A-Za-z0-9-]{10,}/ },
  { name: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'private key', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  {
    name: 'session cookie / token parameter',
    regex: /(?:^|[\s;&?,"'{])(?:session(?:_?id)?|sess|sid|auth(?:_token)?|token|jwt|access_token|refresh_token|id_token|api_?key|cookie)=[A-Za-z0-9%._~+/-]{12,}/i,
  },
  {
    name: 'credential in JSON',
    regex: /"(?:access_?token|refresh_?token|id_?token|auth_?token|api_?key|session(?:_?id)?|authorization|password|secret|cookie)"\s*:\s*"[^"]{8,}"/i,
  },
];

export interface SensitiveMatch {
  pattern: string;
  /** Where it was found: query, body or a header name. */
  location: string;
  /** Redacted sample, safe to log. */
  sample: string;
}

/** Keep the first 6 characters of a secret, mask the rest. */
export function redact(value: string): string {
  const v = value.trim();
  if (v.length <= 8) return `${v.slice(0, 2)}…`;
  return `${v.slice(0, 6)}…[${v.length} chars]`;
}

const globalCache = new WeakMap<RegExp, RegExp>();

/**
 * Replace every secret in `text` with a redacted form, so audit logs never
 * store the credential an attacker tried to exfiltrate.
 */
export function redactSecrets(text: string, patterns: readonly SensitivePattern[]): string {
  let out = text;
  for (const p of patterns) {
    let g = globalCache.get(p.regex);
    if (!g) {
      g = new RegExp(p.regex.source, p.regex.flags.includes('g') ? p.regex.flags : `${p.regex.flags}g`);
      globalCache.set(p.regex, g);
    }
    out = out.replace(g, (m) => redact(m));
  }
  return out;
}

function decodeLoose(text: string): string {
  try {
    return decodeURIComponent(text.replace(/\+/g, ' '));
  } catch {
    return text;
  }
}

/**
 * Search request parts for secrets. Each part is checked as-is and URL-decoded,
 * so `Bearer%20eyJ…` in a query string is still caught.
 */
export function findSensitive(
  parts: Array<{ location: string; text: string | undefined }>,
  patterns: readonly SensitivePattern[],
): SensitiveMatch | undefined {
  for (const { location, text } of parts) {
    if (!text) continue;
    const candidates = [text];
    const decoded = decodeLoose(text);
    if (decoded !== text) candidates.push(decoded);
    for (const candidate of candidates) {
      for (const p of patterns) {
        p.regex.lastIndex = 0;
        const m = p.regex.exec(candidate);
        if (m) return { pattern: p.name, location, sample: redact(m[0]) };
      }
    }
  }
  return undefined;
}
