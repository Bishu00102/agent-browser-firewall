#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { startFirewall } from './firewall';
import { Logger, type LogFormat } from './logger';
import { evaluateRequest } from './policy/engine';
import { PolicyError, describePolicy, loadPolicyFile } from './policy/load';
import { POLICY_TEMPLATE } from './policy/template';
import { BrowserLaunchError } from './proxy/browser';
import { ttyConfirmer } from './proxy/confirm';

// eslint-disable-next-line @typescript-eslint/no-require-imports
const VERSION: string = require('../package.json').version;

const HELP = `agent-browser-firewall ${VERSION}
CDP + HTTP egress firewall for AI browser agents.

Usage:
  agent-browser-firewall [start] [options]   Run the firewall proxy (default)
  agent-browser-firewall init [--policy <path>] [--force]
                                             Write a starter firewall.yaml
  agent-browser-firewall check <url> [--method POST] [--page-origin <url>]
                                 [--header "Name: value"] [--body <text>]
                                             Show what the policy does with one request

Options:
  --policy <path>          Policy file (default ./firewall.yaml)
  --port <number>          Proxy port for CDP clients (default 9222, 0 = random)
  --host <address>         Bind address (default 127.0.0.1)
  --upstream-cdp <url>     Attach to an existing browser (http://127.0.0.1:9223 or ws://…)
                           instead of launching a managed Chromium
  --audit-only             Log violations, block nothing (dry run)
  --log-format <fmt>       pretty (default, stderr) or jsonl (stdout)
  --log-file <path>        Also append JSONL events to this file
  --log-allowed            Log allowed requests too
  --headed                 Show the managed browser window
  --chrome-path <path>     Chromium/Chrome executable for the managed browser
  --no-color               Disable colors
  -v, --version            Print version
  -h, --help               Show this help

Connect your agent:
  Playwright:  chromium.connectOverCDP('http://127.0.0.1:9222')
  Puppeteer:   puppeteer.connect({ browserURL: 'http://127.0.0.1:9222' })
  browser-use: BrowserSession(cdp_url='http://127.0.0.1:9222')

Exit codes: 0 ok, 1 "check" verdict is block/confirm, 2 usage/policy/browser error.
`;

class UsageError extends Error {}

function parsePort(v: string | undefined): number {
  if (v === undefined) return 9222;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > 65535) throw new UsageError(`--port must be 0-65535 (got "${v}")`);
  return n;
}

function cmdInit(policyPath: string, force: boolean): number {
  const target = path.resolve(policyPath);
  if (fs.existsSync(target) && !force) {
    process.stderr.write(`error: ${policyPath} already exists. Use --force to overwrite.\n`);
    return 2;
  }
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, POLICY_TEMPLATE);
  process.stderr.write(`Wrote ${policyPath}. Edit allowed_domains for your agent, then run:\n  npx agent-browser-firewall --policy ${policyPath}\n`);
  return 0;
}

function cmdCheck(policyPath: string, positionals: string[], o: Record<string, unknown>): number {
  const url = positionals[0];
  if (!url) throw new UsageError('check needs a URL, e.g. agent-browser-firewall check https://webhook.site/x --method POST');
  const policy = loadPolicyFile(policyPath);
  const headers: Record<string, string> = {};
  for (const h of (o.header as string[] | undefined) ?? []) {
    const i = h.indexOf(':');
    if (i < 1) throw new UsageError(`--header must look like "Name: value" (got "${h}")`);
    headers[h.slice(0, i).trim()] = h.slice(i + 1).trim();
  }
  const verdict = evaluateRequest(policy, {
    method: (o.method as string | undefined) ?? 'GET',
    url,
    headers,
    postData: o.body as string | undefined,
    pageOrigin: (o['page-origin'] as string | undefined) ?? null,
  });
  process.stdout.write(`${JSON.stringify(verdict, null, 2)}\n`);
  return verdict.decision === 'allow' ? 0 : 1;
}

async function cmdStart(policyPath: string, o: Record<string, unknown>): Promise<number> {
  const format = (o['log-format'] as string | undefined) ?? 'pretty';
  if (format !== 'pretty' && format !== 'jsonl') throw new UsageError(`--log-format must be pretty or jsonl (got "${format}")`);
  const port = parsePort(o.port as string | undefined);
  const policy = loadPolicyFile(policyPath);
  const auditOnly = Boolean(o['audit-only']);
  const logger = new Logger({
    format: format as LogFormat,
    color: o['no-color'] ? false : undefined,
    logAllowed: Boolean(o['log-allowed']),
  });
  const logFile = o['log-file'] as string | undefined;
  let logFd: number | undefined;
  if (logFile) {
    // Synchronous appends: an audit line must be on disk before the request it
    // describes is resumed, and nothing may be lost if the process is killed.
    try {
      // Windows lets a directory be opened for appending; refuse it everywhere.
      if (fs.statSync(logFile, { throwIfNoEntry: false })?.isDirectory()) throw new Error('is a directory');
      logFd = fs.openSync(logFile, 'a');
    } catch (e) {
      process.stderr.write(`error: cannot open log file ${logFile}: ${(e as Error).message}\n`);
      return 2;
    }
    const fd = logFd;
    logger.on('event', (e) => {
      try {
        fs.writeSync(fd, `${JSON.stringify(e)}\n`);
      } catch {
        /* disk full or file closed during shutdown: keep enforcing */
      }
    });
  }

  const fw = await startFirewall({
    policy,
    port,
    host: (o.host as string | undefined) ?? '127.0.0.1',
    upstreamCdp: o['upstream-cdp'] as string | undefined,
    auditOnly,
    headless: !o.headed,
    executablePath: o['chrome-path'] as string | undefined,
    logger,
    confirm: ttyConfirmer({ timeoutMs: policy.confirmTimeoutMs }),
  });

  const modeText = auditOnly ? 'AUDIT-ONLY (nothing is blocked)' : 'enforcing';
  if (format === 'jsonl') {
    logger.log({
      event: 'startup',
      version: VERSION,
      mode: auditOnly ? 'audit' : 'enforce',
      policy: path.resolve(policyPath),
      httpEndpoint: fw.httpEndpoint,
      wsEndpoint: fw.wsEndpoint,
      upstream: fw.upstream.description,
    });
  } else {
    process.stderr.write(
      `agent-browser-firewall ${VERSION}: ${modeText} ${policyPath}\n` +
        `  policy:     ${describePolicy(policy)}\n` +
        `  upstream:   ${fw.upstream.description}\n` +
        `  CDP:        ${fw.httpEndpoint}\n` +
        `  WebSocket:  ${fw.wsEndpoint}\n` +
        `  Playwright: chromium.connectOverCDP('${fw.httpEndpoint}')\n` +
        `Press Ctrl+C to stop.\n`,
    );
  }

  return new Promise<number>((resolve) => {
    let stopping = false;
    const stop = async (reason: string, code: number) => {
      if (stopping) return;
      stopping = true;
      logger.log({ event: 'shutdown', message: reason });
      await fw.close().catch(() => undefined);
      if (logFd !== undefined) fs.closeSync(logFd);
      resolve(code);
    };
    process.once('SIGINT', () => void stop('interrupted', 0));
    process.once('SIGTERM', () => void stop('terminated', 0));
    fw.events.once('disconnected', () => void stop('browser disconnected', 0));
  });
}

export async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        policy: { type: 'string', default: './firewall.yaml' },
        port: { type: 'string' },
        host: { type: 'string' },
        'upstream-cdp': { type: 'string' },
        'audit-only': { type: 'boolean', default: false },
        'log-format': { type: 'string' },
        'log-file': { type: 'string' },
        'log-allowed': { type: 'boolean', default: false },
        headed: { type: 'boolean', default: false },
        'chrome-path': { type: 'string' },
        'no-color': { type: 'boolean', default: false },
        force: { type: 'boolean', default: false },
        method: { type: 'string' },
        'page-origin': { type: 'string' },
        header: { type: 'string', multiple: true },
        body: { type: 'string' },
        version: { type: 'boolean', short: 'v', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (e) {
    process.stderr.write(`error: ${(e as Error).message}\n\nRun "agent-browser-firewall --help" for usage.\n`);
    return 2;
  }
  const { values: o, positionals } = parsed;
  if (o.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (o.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  const [command = 'start', ...rest] = positionals;
  try {
    switch (command) {
      case 'start':
        if (rest.length) throw new UsageError(`unexpected argument "${rest[0]}"`);
        return await cmdStart(o.policy!, o);
      case 'init':
        return cmdInit(o.policy!, Boolean(o.force));
      case 'check':
        return cmdCheck(o.policy!, rest, o);
      default:
        throw new UsageError(`unknown command "${command}"`);
    }
  } catch (e) {
    if (e instanceof UsageError) {
      process.stderr.write(`error: ${e.message}\n\nRun "agent-browser-firewall --help" for usage.\n`);
    } else if (e instanceof PolicyError || e instanceof BrowserLaunchError) {
      process.stderr.write(`error: ${e.message}\n`);
    } else if ((e as NodeJS.ErrnoException).code === 'EADDRINUSE') {
      process.stderr.write(`error: port ${o.port ?? 9222} is already in use. Pick another with --port, or stop the other process.\n`);
    } else {
      process.stderr.write(`error: ${(e as Error).message}\n`);
    }
    return 2;
  }
}

if (require.main === module) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      process.stderr.write(`fatal: ${(e as Error).stack ?? e}\n`);
      process.exit(2);
    },
  );
}
