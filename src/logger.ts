import { EventEmitter } from 'node:events';
import type { Writable } from 'node:stream';

export type LogFormat = 'pretty' | 'jsonl';

/** Outcome recorded for a request or navigation. */
export type FirewallAction =
  | 'BLOCKED' // refused by an enforcing rule
  | 'DENIED' // protected action refused at the confirmation prompt (or non-interactive)
  | 'CONFIRMED' // protected action approved by a human
  | 'STRIPPED' // allowed, with credential headers removed
  | 'AUDIT' // --audit-only: would have been blocked / confirmed / stripped
  | 'ALLOWED';

export interface FirewallEvent {
  ts: string;
  event: 'request' | 'navigation' | 'startup' | 'shutdown' | 'info' | 'warning' | 'error';
  action?: FirewallAction;
  /** "enforce" or "audit" */
  mode?: 'enforce' | 'audit';
  rule?: string;
  method?: string;
  url?: string;
  pageOrigin?: string | null;
  resourceType?: string;
  reason?: string;
  detail?: string;
  matched?: string;
  strippedHeaders?: string[];
  /** Which layer acted: "cdp" (command filter) or "fetch" (network interception). */
  layer?: 'cdp' | 'fetch' | 'http';
  /** Would-be outcome for AUDIT events. */
  wouldBe?: string;
  message?: string;
  [extra: string]: unknown;
}

export interface LoggerOptions {
  format?: LogFormat;
  /** Destination for JSONL events (default stdout). */
  out?: Writable;
  /** Destination for pretty logs and messages (default stderr). */
  err?: Writable;
  color?: boolean;
  /** Also print ALLOWED requests (always emitted as events). */
  logAllowed?: boolean;
  /** Print nothing (events are still emitted). */
  silent?: boolean;
}

const C = {
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  dim: '\x1b[2m',
  bold: '\x1b[1m',
  reset: '\x1b[0m',
};

const ACTION_COLOR: Record<FirewallAction, string> = {
  BLOCKED: C.red,
  DENIED: C.red,
  CONFIRMED: C.green,
  STRIPPED: C.magenta,
  AUDIT: C.yellow,
  ALLOWED: C.dim,
};

/** Structured event log. Every event is emitted as 'event'; printing depends on options. */
export class Logger extends EventEmitter {
  readonly format: LogFormat;
  private readonly out: Writable;
  private readonly err: Writable;
  private readonly color: boolean;
  private readonly logAllowed: boolean;
  private readonly silent: boolean;

  constructor(opts: LoggerOptions = {}) {
    super();
    this.format = opts.format ?? 'pretty';
    this.out = opts.out ?? process.stdout;
    this.err = opts.err ?? process.stderr;
    this.color = opts.color ?? Boolean((this.err as NodeJS.WriteStream).isTTY && !process.env.NO_COLOR);
    this.logAllowed = opts.logAllowed ?? false;
    this.silent = opts.silent ?? false;
  }

  log(ev: Partial<FirewallEvent> & Pick<FirewallEvent, 'event'>): FirewallEvent {
    const event = { ts: new Date().toISOString(), ...ev } as FirewallEvent;
    this.emit('event', event);
    if (this.silent) return event;
    if (event.action === 'ALLOWED' && !this.logAllowed) return event;
    if (this.format === 'jsonl') {
      this.out.write(`${JSON.stringify(event)}\n`);
    } else {
      this.err.write(`${this.pretty(event)}\n`);
    }
    return event;
  }

  info(message: string, extra: Record<string, unknown> = {}): void {
    this.log({ event: 'info', message, ...extra });
  }

  warn(message: string, extra: Record<string, unknown> = {}): void {
    this.log({ event: 'warning', message, ...extra });
  }

  error(message: string, extra: Record<string, unknown> = {}): void {
    this.log({ event: 'error', message, ...extra });
  }

  private paint(color: string, text: string): string {
    return this.color ? `${color}${text}${C.reset}` : text;
  }

  private pretty(e: FirewallEvent): string {
    const time = this.paint(C.dim, e.ts.slice(11, 19));
    if (!e.action) {
      const tag = e.event === 'error' ? this.paint(C.red, 'error') : e.event === 'warning' ? this.paint(C.yellow, 'warn ') : this.paint(C.cyan, 'info ');
      return `${time} ${tag} ${e.message ?? ''}`;
    }
    const action = this.paint(ACTION_COLOR[e.action] + C.bold, e.action.padEnd(9));
    const what = `${e.event === 'navigation' ? 'NAVIGATE' : (e.method ?? 'GET')} ${e.url ?? ''}`;
    const bits: string[] = [];
    if (e.rule) bits.push(`rule=${e.rule}`);
    if (e.wouldBe) bits.push(`would=${e.wouldBe}`);
    if (e.pageOrigin) bits.push(`page=${e.pageOrigin}`);
    if (e.strippedHeaders?.length) bits.push(`stripped=${e.strippedHeaders.join(',')}`);
    const why = e.reason ? `\n           ${this.paint(C.dim, e.reason + (e.detail ? ` [${e.detail}]` : ''))}` : '';
    return `${time} ${action} ${what}  ${this.paint(C.dim, bits.join(' '))}${why}`;
  }
}
