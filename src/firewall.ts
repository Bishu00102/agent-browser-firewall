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
    conn = await CdpConnection.connect(upstream.browserWsUrl);
    const guard = new NetworkGuard(conn, {
      policy: opts.policy,
      logger,
      auditOnly: opts.auditOnly ?? false,
      confirm: opts.confirm ?? denyAll,
    });
    await guard.start();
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
