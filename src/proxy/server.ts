import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Duplex } from 'node:stream';
import WebSocket, { WebSocketServer, type RawData } from 'ws';
import { evaluateRequest } from '../policy/engine';
import { isIpLiteral } from '../policy/match';
import { redactSecrets } from '../policy/sensitive';
import type { Logger } from '../logger';
import { MAX_CDP_PAYLOAD } from './cdp-client';
import type { Upstream } from './browser';
import type { NetworkGuard } from './guard';

export interface ProxyServerOptions {
  host: string;
  port: number;
  upstream: Upstream;
  guard: NetworkGuard;
  logger: Logger;
}

export interface ProxyServer {
  host: string;
  port: number;
  close(): Promise<void>;
}

/** URL schemes a navigation may use without a policy check. */
const NON_NETWORK = /^(about|data|blob|chrome|chrome-error|devtools|javascript):/i;

/**
 * Accept only loopback/IP Host headers (as Chrome does) so a web page cannot
 * reach the proxy through DNS rebinding.
 */
function hostAllowed(hostHeader: string | undefined, bindHost: string): boolean {
  if (!hostHeader) return false;
  let h = hostHeader.toLowerCase();
  const v6 = /^\[([^\]]+)\](?::\d+)?$/.exec(h);
  h = v6 ? v6[1] : h.replace(/:\d+$/, '');
  return h === 'localhost' || h.endsWith('.localhost') || isIpLiteral(h) || h === bindHost.toLowerCase();
}

/** Browser pages may not open the CDP socket (cross-site WebSocket hijacking). */
function originAllowed(origin: string | undefined): boolean {
  if (!origin) return true;
  if (origin.startsWith('devtools://')) return true;
  try {
    const u = new URL(origin);
    return u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]';
  } catch {
    return false;
  }
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const text = typeof body === 'string' ? body : JSON.stringify(body, null, 2);
  res.writeHead(status, { 'content-type': 'application/json; charset=UTF-8', 'cache-control': 'no-store' });
  res.end(text);
}

export async function startProxyServer(opts: ProxyServerOptions): Promise<ProxyServer> {
  const { upstream, guard, logger } = opts;
  const sockets = new Set<WebSocket>();
  const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false, maxPayload: MAX_CDP_PAYLOAD });

  const rewrite = (text: string, proxyHost: string) => text.split(upstream.hostPort).join(proxyHost);

  const checkNavigation = (url: string, pageOrigin: string | null, cdpMethod: string) => {
    if (!url || NON_NETWORK.test(url)) return undefined;
    const verdict = evaluateRequest(guard.policy, { method: 'GET', url, headers: {}, pageOrigin, isNavigation: true, resourceType: 'Document' });
    // Confirm-type rules are left to the network layer, which can prompt.
    if (verdict.decision !== 'block' || guard.auditOnly) return undefined;
    logger.log({
      event: 'navigation',
      action: 'BLOCKED',
      mode: 'enforce',
      layer: 'cdp',
      rule: verdict.rule,
      method: 'GET',
      url: redactSecrets(url, guard.policy.sensitivePatterns),
      pageOrigin,
      resourceType: 'Document',
      reason: verdict.reason,
      matched: verdict.matched,
      cdpMethod,
    });
    return verdict;
  };

  const server = http.createServer((req, res) => {
    void (async () => {
      if (!hostAllowed(req.headers.host, opts.host)) {
        return sendJson(res, 403, { error: 'Host header is not allowed (DNS-rebinding protection). Use localhost or an IP address.' });
      }
      const url = new URL(req.url ?? '/', 'http://proxy');
      const p = url.pathname.replace(/\/+$/, '') || '/';
      const proxyHost = req.headers.host!;
      if (p === '/') {
        return sendJson(res, 200, { name: 'agent-browser-firewall', endpoints: ['/json/version', '/json/list', '/json/new?<url>'] });
      }
      if (!p.startsWith('/json')) return sendJson(res, 404, { error: `unknown endpoint ${p}` });

      if (p === '/json/new') {
        const target = decodeURIComponent(url.search.slice(1));
        const verdict = checkNavigation(target, null, '/json/new');
        if (verdict) return sendJson(res, 403, { error: `agent-browser-firewall blocked navigation to ${target}: ${verdict.reason}` });
      }

      if (!upstream.httpBase) {
        if (p === '/json/version') {
          const v = await guard.conn.send('Browser.getVersion');
          const wsPath = new URL(upstream.browserWsUrl).pathname;
          return sendJson(res, 200, {
            Browser: v.product,
            'Protocol-Version': v.protocolVersion,
            'User-Agent': v.userAgent,
            'V8-Version': v.jsVersion,
            'WebKit-Version': v.revision,
            webSocketDebuggerUrl: `ws://${proxyHost}${wsPath}`,
          });
        }
        return sendJson(res, 404, { error: `${p} is unavailable when attached to a ws:// upstream without HTTP endpoints` });
      }
      try {
        const r = await fetch(`${upstream.httpBase}${req.url}`, { method: req.method === 'PUT' ? 'PUT' : 'GET', signal: AbortSignal.timeout(10_000) });
        const text = await r.text();
        res.writeHead(r.status, { 'content-type': r.headers.get('content-type') ?? 'application/json; charset=UTF-8', 'cache-control': 'no-store' });
        res.end(rewrite(text, proxyHost));
      } catch (e) {
        sendJson(res, 502, { error: `upstream CDP unavailable: ${(e as Error).message}` });
      }
    })().catch((e) => {
      if (!res.headersSent) sendJson(res, 500, { error: (e as Error).message });
    });
  });

  server.on('upgrade', (req: http.IncomingMessage, socket: Duplex, head: Buffer) => {
    const path = req.url ?? '';
    if (!hostAllowed(req.headers.host, opts.host) || !originAllowed(req.headers.origin) || !path.startsWith('/devtools/')) {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (client) => bridge(client, path));
  });

  function bridge(client: WebSocket, path: string): void {
    sockets.add(client);
    const up = new WebSocket(`ws://${upstream.hostPort}${path}`, { perMessageDeflate: false, maxPayload: MAX_CDP_PAYLOAD });
    sockets.add(up);
    const pathTarget = /^\/devtools\/page\/([^/?#]+)/.exec(path)?.[1];
    /** Client sessionId → targetId, learned from traffic. */
    const clientSessions = new Map<string, string>();
    const pendingAttach = new Map<number, string>();
    const queue: string[] = [];
    let chain: Promise<void> = Promise.resolve();

    const toUpstream = (text: string) => {
      if (up.readyState === WebSocket.OPEN) up.send(text);
      else if (up.readyState === WebSocket.CONNECTING) queue.push(text);
    };

    up.on('open', () => {
      for (const m of queue.splice(0)) up.send(m);
    });

    up.on('message', (data: RawData) => {
      const text = data.toString();
      if (text.includes('"Target.attachedToTarget"') || (pendingAttach.size && text.startsWith('{"id"'))) {
        try {
          const msg = JSON.parse(text);
          if (msg.method === 'Target.attachedToTarget' && msg.params?.sessionId) {
            clientSessions.set(msg.params.sessionId, msg.params.targetInfo?.targetId);
          } else if (typeof msg.id === 'number' && pendingAttach.has(msg.id)) {
            if (msg.result?.sessionId) clientSessions.set(msg.result.sessionId, pendingAttach.get(msg.id)!);
            pendingAttach.delete(msg.id);
          }
        } catch {
          /* not JSON */
        }
      }
      if (client.readyState === WebSocket.OPEN) client.send(text);
    });

    const handleClientMessage = async (text: string) => {
      let msg: any;
      try {
        msg = JSON.parse(text);
      } catch {
        return toUpstream(text);
      }
      if (msg?.method === 'Target.attachToTarget' && typeof msg.id === 'number' && msg.params?.targetId) {
        pendingAttach.set(msg.id, msg.params.targetId);
      }
      let navUrl: string | undefined;
      let targetId: string | undefined;
      if (msg?.method === 'Page.navigate') {
        navUrl = msg.params?.url;
        targetId = msg.sessionId ? clientSessions.get(msg.sessionId) : pathTarget;
      } else if (msg?.method === 'Target.createTarget') {
        navUrl = msg.params?.url;
      }
      if (typeof navUrl === 'string' && navUrl && !NON_NETWORK.test(navUrl)) {
        // Make sure network interception is live on the page before it navigates.
        if (targetId) await guard.whenArmed(targetId);
        const verdict = checkNavigation(navUrl, targetId ? guard.topOrigin(targetId) : null, msg.method);
        if (verdict) {
          const reply: Record<string, unknown> = {
            id: msg.id,
            error: { code: -32000, message: `agent-browser-firewall blocked navigation to ${navUrl}: ${verdict.reason}` },
          };
          if (msg.sessionId) reply.sessionId = msg.sessionId;
          if (client.readyState === WebSocket.OPEN) client.send(JSON.stringify(reply));
          return;
        }
      }
      toUpstream(text);
    };

    client.on('message', (data: RawData) => {
      const text = data.toString();
      // Serialise so a message awaiting a check never overtakes earlier ones.
      chain = chain.then(() => handleClientMessage(text)).catch(() => undefined);
    });

    const closeBoth = () => {
      sockets.delete(client);
      sockets.delete(up);
      if (client.readyState === WebSocket.OPEN || client.readyState === WebSocket.CONNECTING) client.close();
      if (up.readyState === WebSocket.OPEN) up.close();
      else if (up.readyState === WebSocket.CONNECTING) up.terminate();
    };
    client.on('close', closeBoth);
    up.on('close', closeBoth);
    client.on('error', closeBoth);
    up.on('error', (err) => {
      logger.warn(`upstream CDP socket error on ${path}: ${err.message}`);
      closeBoth();
    });
  }

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port, opts.host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address() as AddressInfo;

  return {
    host: opts.host,
    port: address.port,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.terminate();
        sockets.clear();
        wss.close();
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
  };
}
