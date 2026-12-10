/** What the firewall does with a request or navigation. */
export type Decision = 'allow' | 'block' | 'confirm';

/** How a matching protected action is handled. */
export type ProtectedActionMode = 'block' | 'confirm';

/** Names of the policy rules, as they appear in logs and verdicts. */
export type RuleName =
  | 'blocked_domains'
  | 'raw_ip_address'
  | 'allowed_domains'
  | 'protected_actions'
  | 'cross_origin_exfiltration'
  | 'strip_auth_on_untrusted';

export interface ProtectedAction {
  /** Upper-case HTTP method, or `*` for any method. */
  method: string;
  /** Glob matched against the path + query (or the full URL if it starts with a scheme). */
  pattern: string;
  action: ProtectedActionMode;
  /** The entry as written in the policy, e.g. `DELETE /api/*`. */
  raw: string;
  regex: RegExp;
  matchFullUrl: boolean;
}

export interface SensitivePattern {
  name: string;
  regex: RegExp;
}

/** A fully parsed and validated policy. */
export interface Policy {
  /** Path the policy was loaded from, if any. */
  source?: string;
  allowedDomains: string[];
  blockedDomains: string[];
  blockRawIpAddresses: boolean;
  blockCrossOriginExfiltration: boolean;
  sensitivePatterns: SensitivePattern[];
  protectedActions: ProtectedAction[];
  stripAuthOnUntrusted: boolean;
  trustedAuthDomains: string[];
  /** Lower-case header names removed on untrusted domains. */
  stripHeaders: string[];
  /** How long an interactive confirmation waits before denying. */
  confirmTimeoutMs: number;
}

/** A request (or navigation) to evaluate. */
export interface RequestInfo {
  method: string;
  url: string;
  headers?: Record<string, string>;
  postData?: string;
  /** Origin of the top-level page that issued the request; null for a blank page. */
  pageOrigin?: string | null;
  resourceType?: string;
  isNavigation?: boolean;
}

export interface Verdict {
  decision: Decision;
  /** The rule that produced a block/confirm (or the strip). */
  rule?: RuleName;
  /** Human-readable explanation. */
  reason: string;
  /** Extra detail, e.g. which secret pattern matched (redacted). */
  detail?: string;
  /** The policy entry that matched, e.g. `*.ngrok.io` or `DELETE /api/*`. */
  matched?: string;
  /** Header names (as sent) that must be removed before the request continues. */
  stripHeaders?: string[];
}
