import fs from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { globToRegExp, normalizeDomainPattern } from './match';
import { DEFAULT_SENSITIVE_PATTERNS } from './sensitive';
import type { Policy, ProtectedAction, ProtectedActionMode, SensitivePattern } from './types';

export class PolicyError extends Error {
  constructor(message: string, public readonly source?: string) {
    super(source ? `${source}: ${message}` : message);
    this.name = 'PolicyError';
  }
}

export const DEFAULT_STRIP_HEADERS = ['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'x-auth-token'];

const KNOWN_KEYS = new Set([
  'version',
  'allowed_domains',
  'blocked_domains',
  'block_raw_ip_addresses',
  'block_cross_origin_exfiltration',
  'sensitive_patterns',
  'protected_actions',
  'protected_action_mode',
  'strip_auth_on_untrusted',
  'trusted_auth_domains',
  'strip_headers',
  'confirm_timeout_seconds',
]);

const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE', '*']);

type Raw = Record<string, unknown>;

function stringList(raw: Raw, key: string, source?: string): string[] {
  const v = raw[key];
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new PolicyError(`\`${key}\` must be a list of strings`, source);
  return v.map((item, i) => {
    if (typeof item !== 'string' || !item.trim()) {
      throw new PolicyError(`\`${key}[${i}]\` must be a non-empty string`, source);
    }
    return item.trim();
  });
}

function bool(raw: Raw, key: string, fallback: boolean, source?: string): boolean {
  const v = raw[key];
  if (v === undefined || v === null) return fallback;
  if (typeof v !== 'boolean') throw new PolicyError(`\`${key}\` must be true or false`, source);
  return v;
}

function mode(value: unknown, where: string, source?: string): ProtectedActionMode {
  if (value === 'block' || value === 'confirm') return value;
  throw new PolicyError(`${where} must be "block" or "confirm"`, source);
}

/** Parse `DELETE /api/*` (or `{ method, path, action }`) into a ProtectedAction. */
export function parseProtectedAction(
  entry: unknown,
  index: number,
  defaultMode: ProtectedActionMode,
  source?: string,
): ProtectedAction {
  const where = `\`protected_actions[${index}]\``;
  let method: string;
  let pattern: string;
  let action = defaultMode;
  let raw: string;
  if (typeof entry === 'string') {
    const m = /^\s*([A-Za-z*]+)\s+(\S+)\s*$/.exec(entry);
    if (!m) throw new PolicyError(`${where} must look like "METHOD /path/pattern*" (got "${entry}")`, source);
    method = m[1].toUpperCase();
    pattern = m[2];
    raw = `${method} ${pattern}`;
  } else if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
    const o = entry as Raw;
    if (typeof o.path !== 'string' || !o.path.trim()) throw new PolicyError(`${where}.path must be a string`, source);
    method = typeof o.method === 'string' ? o.method.toUpperCase() : '*';
    pattern = o.path.trim();
    if (o.action !== undefined) action = mode(o.action, `${where}.action`, source);
    raw = `${method} ${pattern}`;
  } else {
    throw new PolicyError(`${where} must be a string or an object`, source);
  }
  if (!METHODS.has(method)) throw new PolicyError(`${where}: unknown HTTP method "${method}"`, source);
  const matchFullUrl = /^[a-z*][a-z0-9+.*-]*:\/\//i.test(pattern);
  return { method, pattern, action, raw, regex: globToRegExp(pattern, 'i'), matchFullUrl };
}

function sensitivePatterns(raw: Raw, source?: string): SensitivePattern[] {
  const v = raw.sensitive_patterns;
  if (v === undefined || v === null) return [...DEFAULT_SENSITIVE_PATTERNS];
  if (!Array.isArray(v)) throw new PolicyError('`sensitive_patterns` must be a list', source);
  const extra = v.map((item, i): SensitivePattern => {
    const where = `\`sensitive_patterns[${i}]\``;
    let name: string;
    let pattern: string;
    if (typeof item === 'string') {
      name = `custom pattern #${i + 1}`;
      pattern = item;
    } else if (item && typeof item === 'object' && typeof (item as Raw).regex === 'string') {
      pattern = (item as Raw).regex as string;
      name = typeof (item as Raw).name === 'string' ? ((item as Raw).name as string) : `custom pattern #${i + 1}`;
    } else {
      throw new PolicyError(`${where} must be a regex string or { name, regex }`, source);
    }
    try {
      return { name, regex: new RegExp(pattern, 'i') };
    } catch (e) {
      throw new PolicyError(`${where} is not a valid regular expression: ${(e as Error).message}`, source);
    }
  });
  return [...DEFAULT_SENSITIVE_PATTERNS, ...extra];
}

/** Validate a parsed YAML/JSON object and turn it into a Policy. */
export function policyFromObject(input: unknown, source?: string): Policy {
  if (input === null || input === undefined) input = {};
  if (typeof input !== 'object' || Array.isArray(input)) {
    throw new PolicyError('the policy must be a YAML mapping (key: value pairs)', source);
  }
  const raw = input as Raw;
  const unknown = Object.keys(raw).filter((k) => !KNOWN_KEYS.has(k));
  if (unknown.length) {
    throw new PolicyError(
      `unknown key${unknown.length > 1 ? 's' : ''} ${unknown.map((k) => `\`${k}\``).join(', ')}. Valid keys: ${[...KNOWN_KEYS].join(', ')}`,
      source,
    );
  }
  if (raw.version !== undefined && raw.version !== 1) throw new PolicyError('`version` must be 1', source);

  const defaultMode = raw.protected_action_mode === undefined ? 'confirm' : mode(raw.protected_action_mode, '`protected_action_mode`', source);
  const pa = raw.protected_actions;
  if (pa !== undefined && pa !== null && !Array.isArray(pa)) throw new PolicyError('`protected_actions` must be a list', source);
  const protectedActions = ((pa as unknown[] | null | undefined) ?? []).map((e, i) => parseProtectedAction(e, i, defaultMode, source));

  const timeout = raw.confirm_timeout_seconds;
  if (timeout !== undefined && (typeof timeout !== 'number' || timeout <= 0)) {
    throw new PolicyError('`confirm_timeout_seconds` must be a positive number', source);
  }

  const domains = (key: string) => stringList(raw, key, source).map((d) => {
    const n = normalizeDomainPattern(d);
    if (!n) throw new PolicyError(`\`${key}\` contains an empty domain ("${d}")`, source);
    return d;
  });

  return {
    source,
    allowedDomains: domains('allowed_domains'),
    blockedDomains: domains('blocked_domains'),
    blockRawIpAddresses: bool(raw, 'block_raw_ip_addresses', true, source),
    blockCrossOriginExfiltration: bool(raw, 'block_cross_origin_exfiltration', true, source),
    sensitivePatterns: sensitivePatterns(raw, source),
    protectedActions,
    stripAuthOnUntrusted: bool(raw, 'strip_auth_on_untrusted', true, source),
    trustedAuthDomains: domains('trusted_auth_domains'),
    stripHeaders: raw.strip_headers === undefined ? [...DEFAULT_STRIP_HEADERS] : stringList(raw, 'strip_headers', source).map((h) => h.toLowerCase()),
    confirmTimeoutMs: typeof timeout === 'number' ? timeout * 1000 : 60_000,
  };
}

/** Parse policy YAML text. */
export function parsePolicy(yamlText: string, source?: string): Policy {
  let data: unknown;
  try {
    data = parseYaml(yamlText);
  } catch (e) {
    throw new PolicyError(`invalid YAML: ${(e as Error).message}`, source);
  }
  return policyFromObject(data, source);
}

/** Read and parse a policy file. */
export function loadPolicyFile(path: string): Policy {
  let text: string;
  try {
    text = fs.readFileSync(path, 'utf8');
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new PolicyError(`policy file not found. Create one with "agent-browser-firewall init".`, path);
    }
    throw new PolicyError(`cannot read policy: ${(e as Error).message}`, path);
  }
  return parsePolicy(text, path);
}

/** One-line description of a policy for startup logs. */
export function describePolicy(p: Policy): string {
  const parts = [
    `${p.allowedDomains.length ? p.allowedDomains.length : 'any'} allowed domain${p.allowedDomains.length === 1 ? '' : 's'}`,
    `${p.blockedDomains.length} blocked`,
    `${p.protectedActions.length} protected action${p.protectedActions.length === 1 ? '' : 's'}`,
    `exfiltration guard ${p.blockCrossOriginExfiltration ? 'on' : 'off'}`,
    `auth stripping ${p.stripAuthOnUntrusted ? 'on' : 'off'}`,
  ];
  return parts.join(', ');
}
