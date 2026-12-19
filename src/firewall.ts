import { EventEmitter } from 'node:events';
import { Logger, type FirewallEvent } from './logger';
import type { Policy } from './policy/types';
import { attachUpstream, launchChromium, type Upstream } from './proxy/browser';
import { CdpConnection } from './proxy/cdp-client';
import { denyAll, type Confirmer } from './proxy/confirm';
import { NetworkGuard } from './proxy/guard';
import { startProxyServer, type ProxyServer } from './proxy/server';

export interface FirewallOptions {
  policy: Policy;
  /** Proxy port (default 9222; 0 picks a free port). */
  port?: number;
  /** Proxy bind address (default 127.0.0.1). */
  host?: string;
  /** Give up (and close the browser) if connecting or arming interception takes longer. Default 30 s. */
  startTimeoutMs?: number;
  /** Attach to an existing browser (http://host:port or ws://…) instead of launching one. */
  upstreamCdp?: string;
  /** Log violations without blocking anything. */
  auditOnly?: boolean;
  /** Launch the managed browser headless (default true). */
  headless?: boolean;
  executablePath?: string;
  chromeArgs?: string[];
  logger?: Logger;
  /** Decides protected actions. Default: deny (non-interactive). */
  confirm?: Confirmer;
}

export interface Firewall {
  /** Give this to Playwright `connectOverCDP` / Puppeteer `browserURL`. */
  httpEndpoint: string;
  /** Browser-level WebSocket endpoint through the firewall. */
  wsEndpoint: string;
  port: number;
  upstream: Upstream;
  guard: NetworkGuard;
  logger: Logger;
  /** Emits 'event' for every FirewallEvent and 'disconnected' if the browser goes away. */
  events: EventEmitter;
  close(): Promise<void>;
}

async function withTimeout<T>(p: Promise<T>, ms: number, what: string, onLate?: (value: T) => void): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  let timedOut = false;
  if (onLate) p.then((v) => timedOut && onLate(v), () => undefined);
  try {
    return await Promise.race([
      p,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          reject(new Error(`timed out after ${ms / 1000}s ${what}`));
        }, ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Start the firewall: launch or attach to Chromium, arm interception, open the proxy. */
export async function startFirewall(opts: FirewallOptions): Promise<Firewall> {
  const logger = opts.logger ?? new Logger({ silent: true });
  const host = opts.host ?? '127.0.0.1';
  const upstream = opts.upstreamCdp
    ? await attachUpstream(opts.upstreamCdp)
    : await launchChromium({ headless: opts.headless ?? true, executablePath: opts.executablePath, args: opts.chromeArgs });

  let conn: CdpConnection | undefined;
  let proxy: ProxyServer | undefined;
  try {
    // Connecting and arming interception normally take well under a second. If the browser
    // stops answering, fail (and close it below) instead of hanging forever.
    const startTimeoutMs = opts.startTimeoutMs ?? 30_000;
    conn = await withTimeout(CdpConnection.connect(upstream.browserWsUrl), startTimeoutMs, 'connecting to the browser', (late) => late.close());
    const guard = new NetworkGuard(conn, {
      policy: opts.policy,
      logger,
      auditOnly: opts.auditOnly ?? false,
      confirm: opts.confirm ?? denyAll,
    });
    await withTimeout(guard.start(), startTimeoutMs, 'arming network interception');
    proxy = await startProxyServer({ host, port: opts.port ?? 9222, upstream, guard, logger });

    const events = new EventEmitter();
    const forward = (e: FirewallEvent) => events.emit('event', e);
    logger.on('event', forward);

    const hostForUrl = host.includes(':') ? `[${host}]` : host === '0.0.0.0' ? '127.0.0.1' : host;
    const wsPath = new URL(upstream.browserWsUrl).pathname;
    let closed = false;
    const fw: Firewall = {
      httpEndpoint: `http://${hostForUrl}:${proxy.port}`,
      wsEndpoint: `ws://${hostForUrl}:${proxy.port}${wsPath}`,
      port: proxy.port,
      upstream,
      guard,
      logger,
      events,
      async close() {
        if (closed) return;
        closed = true;
        logger.off('event', forward);
        await proxy!.close();
        conn!.close();
        await upstream.close();
      },
    };
    conn.on('close', () => {
      if (!closed) events.emit('disconnected');
    });
    return fw;
  } catch (e) {
    await proxy?.close().catch(() => undefined);
    conn?.close();
    await upstream.close().catch(() => undefined);
    throw e;
  }
}
