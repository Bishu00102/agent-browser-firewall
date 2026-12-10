import readline from 'node:readline';
import type { Readable, Writable } from 'node:stream';

export interface ConfirmRequest {
  method: string;
  url: string;
  pageOrigin?: string | null;
  rule?: string;
  matched?: string;
  reason?: string;
}

/** Decides whether a protected action may proceed. */
export type Confirmer = (req: ConfirmRequest) => Promise<boolean>;

/** Always refuses. Used when no human can answer. */
export const denyAll: Confirmer = async () => false;

export interface TtyConfirmerOptions {
  input?: Readable & { isTTY?: boolean };
  output?: Writable;
  timeoutMs?: number;
}

/**
 * Ask `[y/N]` on the terminal. Questions are serialised so concurrent requests
 * do not interleave. Returns false when stdin is not a TTY or on timeout.
 */
export function ttyConfirmer(opts: TtyConfirmerOptions = {}): Confirmer {
  const input = opts.input ?? process.stdin;
  const output = opts.output ?? process.stderr;
  const timeoutMs = opts.timeoutMs ?? 60_000;
  let chain: Promise<unknown> = Promise.resolve();

  const ask = (req: ConfirmRequest): Promise<boolean> =>
    new Promise((resolve) => {
      if (!input.isTTY) return resolve(false);
      const rl = readline.createInterface({ input, output, terminal: true });
      let settled = false;
      const finish = (answer: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        rl.close();
        resolve(answer);
      };
      const timer = setTimeout(() => {
        output.write('\n  no answer, denied.\n');
        finish(false);
      }, timeoutMs);
      const origin = req.pageOrigin ? ` from ${req.pageOrigin}` : '';
      rl.question(
        `\n\x07[agent-browser-firewall] Protected action: ${req.method} ${req.url}${origin}\n` +
          `  rule ${req.rule ?? 'protected_actions'}${req.matched ? ` ("${req.matched}")` : ''}. Allow it? [y/N] `,
        (answer) => finish(/^\s*y(es)?\s*$/i.test(answer)),
      );
      rl.on('close', () => finish(false));
    });

  return (req) => {
    const result = chain.then(() => ask(req));
    chain = result.catch(() => undefined);
    return result;
  };
}
