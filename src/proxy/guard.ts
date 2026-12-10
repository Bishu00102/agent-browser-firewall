import { evaluateRequest } from '../policy/engine';
import { redactSecrets } from '../policy/sensitive';
import type { Policy, RequestInfo, Verdict } from '../policy/types';
import type { FirewallAction, Logger } from '../logger';
import type { CdpConnection } from './cdp-client';
import type { Confirmer } from './confirm';

/** Target types whose network traffic is intercepted with Fetch.enable. */
const INTERCEPT_TYPES = new Set(['page', 'iframe', 'worker', 'shared_worker', 'service_worker']);
/** Target types that can host child targets (OOPIFs, workers). */
const PARENT_TYPES = new Set(['page', 'iframe']);

interface TargetState {
  targetId: string;
  type: string;
  url: string;
  parentTargetId?: string;
  armed: boolean;
  waiters: Array<() => void>;
}

export interface GuardOptions {
  policy: Policy;
  logger: Logger;
  auditOnly: boolean;
  confirm: Confirmer;
}

export interface GuardStats {
  targets: number;
  intercepted: number;
  blocked: number;
}

function decodePostData(request: any): string | undefined {
  if (typeof request.postData === 'string') return request.postData;
  const entries: Array<{ bytes?: string }> | undefined = request.postDataEntries;
  if (!entries?.length) return undefined;
  try {
    return entries.map((e) => (e.bytes ? Buffer.from(e.bytes, 'base64').toString('utf8') : '')).join('');
  } catch {
    return undefined;
  }
}

function originOf(url: string | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return /^https?:$/.test(u.protocol) ? u.origin : null;
  } catch {
    return null;
  }
}

/**
 * Owns a dedicated CDP connection to the browser. Auto-attaches to every page,
 * iframe and worker (pausing each until interception is armed), enables
 * Fetch request interception, and applies the policy to every paused request.
 */
export class NetworkGuard {
  private readonly targets = new Map<string, TargetState>();
  /** Our flattened sessionId → targetId. */
  private readonly sessions = new Map<string, string>();
  readonly stats: GuardStats = { targets: 0, intercepted: 0, blocked: 0 };

  constructor(
    readonly conn: CdpConnection,
    private readonly opts: GuardOptions,
  ) {}

  get policy(): Policy {
    return this.opts.policy;
  }

  get auditOnly(): boolean {
    return this.opts.auditOnly;
  }

  async start(): Promise<void> {
    this.conn.on('event', (method: string, params: any, sessionId?: string) => this.onEvent(method, params, sessionId));
    await this.conn.send('Target.setDiscoverTargets', { discover: true });
    await this.conn.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
    // Browser-level auto-attach covers new targets; attach any that already exist.
    const { targetInfos } = await this.conn.send<{ targetInfos: any[] }>('Target.getTargets');
    const attachedByUs = new Set(this.sessions.values());
    await Promise.all(
      targetInfos
        .filter((t) => t.type === 'page' && !attachedByUs.has(t.targetId))
        .map(async (t) => {
          this.upsert(t);
          try {
            const { sessionId } = await this.conn.send<{ sessionId: string }>('Target.attachToTarget', { targetId: t.targetId, flatten: true });
            if (!this.sessions.has(sessionId)) await this.onAttached({ sessionId, targetInfo: t, waitingForDebugger: false });
          } catch {
            /* target went away */
          }
        }),
    );
  }

  /** Resolve once Fetch interception is active on `targetId` (or after a timeout). */
  whenArmed(targetId: string, timeoutMs = 3000): Promise<void> {
    const t = this.targets.get(targetId);
    if (t?.armed) return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, timeoutMs);
      const state = t ?? this.upsert({ targetId, type: 'unknown', url: '' });
      state.waiters.push(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  /** Internal state for diagnostics: known targets, our sessions and unanswered CDP commands. */
  debugSnapshot(): object {
    const sessionsByTarget = new Map<string, string[]>();
    for (const [s, t] of this.sessions) sessionsByTarget.set(t, [...(sessionsByTarget.get(t) ?? []), s]);
    return {
      stats: this.stats,
      targets: [...this.targets.values()].map((t) => ({
        targetId: t.targetId,
        type: t.type,
        url: redactSecrets(t.url, this.opts.policy.sensitivePatterns),
        armed: t.armed,
        waiters: t.waiters.length,
        sessions: sessionsByTarget.get(t.targetId) ?? [],
      })),
      pendingCommands: this.conn.pendingCommands(),
    };
  }

  /** Origin of the top-level page that owns `targetId`, or null for blank pages. */
  topOrigin(targetId: string): string | null {
    let t = this.targets.get(targetId);
    for (let i = 0; t?.parentTargetId && i < 16; i++) {
      const parent = this.targets.get(t.parentTargetId);
      if (!parent) break;
      t = parent;
    }
    return originOf(t?.url);
  }

  private upsert(info: { targetId: string; type?: string; url?: string }): TargetState {
    let t = this.targets.get(info.targetId);
    if (!t) {
      t = { targetId: info.targetId, type: info.type ?? 'unknown', url: info.url ?? '', armed: false, waiters: [] };
      this.targets.set(info.targetId, t);
      this.stats.targets++;
    } else {
      if (info.type && info.type !== 'unknown') t.type = info.type;
      if (typeof info.url === 'string') t.url = info.url;
    }
    return t;
  }

  private onEvent(method: string, params: any, sessionId?: string): void {
    switch (method) {
      case 'Target.targetCreated':
      case 'Target.targetInfoChanged':
        this.upsert(params.targetInfo);
        break;
      case 'Target.targetDestroyed':
        this.targets.delete(params.targetId);
        break;
      case 'Target.attachedToTarget':
        void this.onAttached(params, sessionId);
        break;
      case 'Target.detachedFromTarget':
        this.sessions.delete(params.sessionId);
        break;
      case 'Fetch.requestPaused':
        if (sessionId) void this.onRequestPaused(params, sessionId);
        break;
      default:
        break;
    }
  }

  private async onAttached(params: any, parentSessionId?: string): Promise<void> {
    const { sessionId, targetInfo, waitingForDebugger } = params;
    if (this.sessions.has(sessionId)) return;
    this.sessions.set(sessionId, targetInfo.targetId);
    const t = this.upsert(targetInfo);
    if (parentSessionId) {
      const parent = this.sessions.get(parentSessionId);
      if (parent && parent !== t.targetId) t.parentTargetId = parent;
    }
    const tasks: Array<Promise<unknown>> = [];
    if (INTERCEPT_TYPES.has(t.type)) {
      tasks.push(this.conn.send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }, sessionId));
    }
    if (PARENT_TYPES.has(t.type)) {
      tasks.push(this.conn.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sessionId));
    }
    const results = await Promise.allSettled(tasks);
    const fetchFailed = INTERCEPT_TYPES.has(t.type) && results[0]?.status === 'rejected';
    if (fetchFailed && !this.conn.isClosed && this.targets.has(t.targetId)) {
      this.opts.logger.warn(`could not enable interception on ${t.type} ${t.url || t.targetId}`);
    }
    t.armed = true;
    for (const w of t.waiters.splice(0)) w();
    if (waitingForDebugger) {
      await this.conn.send('Runtime.runIfWaitingForDebugger', {}, sessionId).catch(() => undefined);
    }
  }

  private async onRequestPaused(params: any, sessionId: string): Promise<void> {
    const { requestId, request, resourceType } = params;
    const targetId = this.sessions.get(sessionId);
    const pageOrigin = targetId ? this.topOrigin(targetId) : null;
    const info: RequestInfo = {
      method: request.method,
      url: request.url,
      headers: request.headers ?? {},
      postData: decodePostData(request),
      pageOrigin,
      resourceType,
      isNavigation: resourceType === 'Document',
    };
    this.stats.intercepted++;
    let verdict: Verdict;
    try {
      verdict = evaluateRequest(this.opts.policy, info);
    } catch (e) {
      // Fail closed: an evaluation bug must not let a request through.
      verdict = { decision: 'block', reason: `policy evaluation failed: ${(e as Error).message}` };
    }
    try {
      await this.apply(sessionId, requestId, request, info, verdict);
    } catch {
      /* the target navigated away or closed; nothing to resume */
    }
  }

  private record(info: RequestInfo, verdict: Verdict, action: FirewallAction, extra: Record<string, unknown> = {}): void {
    this.opts.logger.log({
      event: info.isNavigation ? 'navigation' : 'request',
      action,
      mode: this.opts.auditOnly ? 'audit' : 'enforce',
      layer: 'fetch',
      rule: verdict.rule,
      method: info.method,
      url: redactSecrets(info.url, this.opts.policy.sensitivePatterns),
      pageOrigin: info.pageOrigin ?? null,
      resourceType: info.resourceType,
      reason: verdict.reason,
      detail: verdict.detail,
      matched: verdict.matched,
      ...extra,
    });
  }

  private async apply(sessionId: string, requestId: string, request: any, info: RequestInfo, verdict: Verdict): Promise<void> {
    const cont = (headers?: Array<{ name: string; value: string }>) =>
      this.conn.send('Fetch.continueRequest', headers ? { requestId, headers } : { requestId }, sessionId);
    const fail = () => this.conn.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }, sessionId);
    const strippedHeaders = () =>
      Object.entries(request.headers ?? {})
        .filter(([name]) => !verdict.stripHeaders?.includes(name))
        .map(([name, value]) => ({ name, value: String(value) }));

    if (this.opts.auditOnly) {
      if (verdict.decision === 'allow' && !verdict.stripHeaders?.length) {
        this.record(info, verdict, 'ALLOWED');
      } else {
        const wouldBe = verdict.decision === 'block' ? 'BLOCKED' : verdict.decision === 'confirm' ? 'CONFIRM' : 'STRIPPED';
        this.record(info, verdict, 'AUDIT', { wouldBe, strippedHeaders: verdict.stripHeaders });
      }
      await cont();
      return;
    }

    if (verdict.decision === 'block') {
      this.stats.blocked++;
      this.record(info, verdict, 'BLOCKED');
      await fail();
      return;
    }

    if (verdict.decision === 'confirm') {
      const approved = await this.opts
        .confirm({ method: info.method, url: info.url, pageOrigin: info.pageOrigin, rule: verdict.rule, matched: verdict.matched, reason: verdict.reason })
        .catch(() => false);
      if (!approved) {
        this.stats.blocked++;
        this.record(info, verdict, 'DENIED');
        await fail();
        return;
      }
      this.record(info, verdict, 'CONFIRMED', { strippedHeaders: verdict.stripHeaders });
      await cont(verdict.stripHeaders?.length ? strippedHeaders() : undefined);
      return;
    }

    if (verdict.stripHeaders?.length) {
      this.record(info, verdict, 'STRIPPED', { strippedHeaders: verdict.stripHeaders });
      await cont(strippedHeaders());
      return;
    }
    this.record(info, verdict, 'ALLOWED');
    await cont();
  }
}
