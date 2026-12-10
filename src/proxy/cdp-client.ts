import { EventEmitter } from 'node:events';
import WebSocket from 'ws';

export const MAX_CDP_PAYLOAD = 512 * 1024 * 1024;

export interface CdpMessage {
  id?: number;
  method?: string;
  params?: any;
  result?: any;
  error?: { code: number; message: string; data?: string };
  sessionId?: string;
}

export class CdpError extends Error {
  constructor(
    public readonly method: string,
    public readonly code: number,
    message: string,
  ) {
    super(`${method}: ${message}`);
    this.name = 'CdpError';
  }
}

/**
 * Minimal Chrome DevTools Protocol client (flattened sessions).
 * Emits `event(method, params, sessionId?)` and `close`.
 */
export class CdpConnection extends EventEmitter {
  private nextId = 1;
  private readonly pending = new Map<number, { method: string; sessionId?: string; sentAt: number; resolve: (v: any) => void; reject: (e: Error) => void }>();
  private closed = false;

  private constructor(private readonly ws: WebSocket) {
    super();
    ws.on('message', (data) => this.onMessage(data.toString()));
    ws.on('close', () => this.onClose());
    ws.on('error', (err) => {
      if (this.listenerCount('error')) this.emit('error', err);
    });
  }

  static connect(url: string, timeoutMs = 15_000): Promise<CdpConnection> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url, { perMessageDeflate: false, maxPayload: MAX_CDP_PAYLOAD, handshakeTimeout: timeoutMs });
      ws.once('open', () => resolve(new CdpConnection(ws)));
      ws.once('error', (err) => reject(new Error(`cannot connect to CDP endpoint ${url}: ${err.message}`)));
    });
  }

  get isClosed(): boolean {
    return this.closed;
  }

  /** Commands still waiting for a reply (for diagnostics). */
  pendingCommands(): Array<{ method: string; sessionId?: string; ageMs: number }> {
    const now = Date.now();
    return [...this.pending.values()].map((p) => ({ method: p.method, sessionId: p.sessionId, ageMs: now - p.sentAt }));
  }

  send<T = any>(method: string, params: object = {}, sessionId?: string): Promise<T> {
    if (this.closed) return Promise.reject(new CdpError(method, -1, 'connection closed'));
    const id = this.nextId++;
    const msg: CdpMessage = { id, method, params };
    if (sessionId) msg.sessionId = sessionId;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { method, sessionId, sentAt: Date.now(), resolve, reject });
      this.ws.send(JSON.stringify(msg), (err) => {
        if (err) {
          this.pending.delete(id);
          reject(err);
        }
      });
    });
  }

  private onMessage(text: string): void {
    let msg: CdpMessage;
    try {
      msg = JSON.parse(text);
    } catch {
      return;
    }
    if (typeof msg.id === 'number') {
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      if (msg.error) p.reject(new CdpError(p.method, msg.error.code, msg.error.message));
      else p.resolve(msg.result ?? {});
      return;
    }
    if (msg.method) this.emit('event', msg.method, msg.params ?? {}, msg.sessionId);
  }

  private onClose(): void {
    if (this.closed) return;
    this.closed = true;
    for (const p of this.pending.values()) p.reject(new CdpError(p.method, -1, 'connection closed'));
    this.pending.clear();
    this.emit('close');
  }

  close(): void {
    if (this.closed) return;
    try {
      this.ws.close();
    } catch {
      /* already closing */
    }
  }
}
