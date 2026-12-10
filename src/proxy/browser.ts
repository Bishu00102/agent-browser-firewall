import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** The real CDP endpoint the firewall sits in front of. */
export interface Upstream {
  /** `http://host:port` for /json endpoints, or null when only a ws:// URL is known. */
  httpBase: string | null;
  /** Browser-level WebSocket URL. */
  browserWsUrl: string;
  /** `host:port` of the upstream, used to rewrite URLs. */
  hostPort: string;
  managed: boolean;
  description: string;
  close(): Promise<void>;
  /** Resolves if the managed browser process exits. */
  exited?: Promise<number | null>;
}

export class BrowserLaunchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BrowserLaunchError';
  }
}

export interface LaunchOptions {
  headless?: boolean;
  executablePath?: string;
  args?: string[];
  timeoutMs?: number;
}

function defaultExecutable(): string {
  let exe: string | undefined;
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    exe = require('playwright').chromium.executablePath();
  } catch {
    exe = undefined;
  }
  if (!exe || !fs.existsSync(exe)) {
    throw new BrowserLaunchError(
      'Chromium is not installed. Run "npx playwright install chromium", or pass --chrome-path / --upstream-cdp.',
    );
  }
  return exe;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function removeDir(dir: string): Promise<void> {
  for (let i = 0; i < 10; i++) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      return;
    } catch {
      await sleep(200); // Chromium on Windows can hold files briefly after exit
    }
  }
}

class LaunchTimeout extends BrowserLaunchError {}

/**
 * Launch a dedicated Chromium with remote debugging on a random local port.
 * A first launch can stall while antivirus scans a fresh browser build, so a
 * timed-out launch is retried once with a new profile.
 */
export async function launchChromium(opts: LaunchOptions = {}): Promise<Upstream> {
  const executable = opts.executablePath ?? defaultExecutable();
  try {
    return await launchOnce(executable, opts);
  } catch (e) {
    if (!(e instanceof LaunchTimeout)) throw e;
    return launchOnce(executable, opts);
  }
}

/** Chrome features that interfere with an automated, intercepted browser. */
const DISABLED_FEATURES = [
  // Chromium aborts preflighted cross-origin redirects with ERR_ABORTED while
  // Fetch interception is enabled (microsoft/playwright#43242).
  'AvoidCorsURLLoaderRestartOnRedirect',
  // Intermittent ERR_NO_BUFFER_SPACE on Windows (crbug.com/572515601).
  'TcpPortRandomizationWin',
  // Startup traffic to Google services that the policy would only log as noise.
  'OptimizationHints',
  'NetworkTimeServiceQuerying',
  'PreconnectToSearch',
  'MediaRouter',
  // Keep the agent's http:// navigations on http:// so verdicts match what it asked for.
  'HttpsUpgrades',
  'HttpsFirstBalancedModeAutoEnable',
];

async function launchOnce(executable: string, opts: LaunchOptions): Promise<Upstream> {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-browser-firewall-'));
  const args = [
    '--remote-debugging-port=0',
    '--remote-debugging-address=127.0.0.1',
    `--user-data-dir=${userDataDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-sync',
    '--metrics-recording-only',
    '--password-store=basic',
    '--use-mock-keychain',
    '--disable-extensions',
    '--disable-component-extensions-with-background-pages',
    '--disable-default-apps',
    '--disable-breakpad',
    '--disable-background-timer-throttling',
    '--disable-backgrounding-occluded-windows',
    '--disable-renderer-backgrounding',
    '--disable-search-engine-choice-screen',
    // Chrome for Testing builds otherwise apply their bundled field-trial config,
    // which turns on experiments. On Windows one of them stalls the first
    // navigation of a new tab while Fetch interception is enabled.
    '--disable-field-trial-config',
    `--disable-features=${DISABLED_FEATURES.join(',')}`,
    // Windows: an elevated parent (e.g. GitHub's Windows runners) otherwise makes
    // Chrome relaunch itself de-elevated, and the first navigations of the
    // instance we are attached to are aborted or never start.
    ...(process.platform === 'win32' ? ['--do-not-de-elevate'] : []),
    ...(opts.headless === false ? [] : ['--headless=new', '--hide-scrollbars', '--mute-audio']),
    // Linux CI runners and root containers cannot start Chrome's sandbox. Keep
    // it everywhere else: this browser loads untrusted pages.
    ...(process.platform === 'linux' && (process.env.CI || process.getuid?.() === 0) ? ['--no-sandbox'] : []),
    ...(opts.args ?? []),
    'about:blank',
  ];
  let proc: ChildProcess;
  try {
    proc = spawn(executable, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  } catch (e) {
    throw new BrowserLaunchError(`cannot start Chromium (${executable}): ${(e as Error).message}`);
  }
  let stderr = '';
  proc.stderr?.on('data', (d) => {
    stderr = (stderr + d.toString()).slice(-4000);
  });
  const exited = new Promise<number | null>((resolve) => proc.once('exit', (code) => resolve(code)));
  let spawnError: Error | undefined;
  proc.once('error', (e) => {
    spawnError = e;
  });

  const portFile = path.join(userDataDir, 'DevToolsActivePort');
  const deadline = Date.now() + (opts.timeoutMs ?? 20_000);
  let port = '';
  let wsPath = '';
  let done = false;
  void exited.then(() => {
    done = true;
  });
  while (Date.now() < deadline) {
    if (spawnError) throw new BrowserLaunchError(`cannot start Chromium (${executable}): ${spawnError.message}`);
    if (done) {
      await removeDir(userDataDir);
      throw new BrowserLaunchError(`Chromium exited during startup.\n${stderr.trim()}`);
    }
    try {
      const [p, wp] = fs.readFileSync(portFile, 'utf8').split(/\r?\n/);
      if (p && wp) {
        port = p.trim();
        wsPath = wp.trim();
        break;
      }
    } catch {
      /* not written yet */
    }
    await sleep(50);
  }
  if (!port) {
    proc.kill();
    await Promise.race([exited, sleep(3000)]);
    await removeDir(userDataDir);
    throw new LaunchTimeout(`timed out waiting for Chromium to open its DevTools port.\n${stderr.trim()}`);
  }

  const hostPort = `127.0.0.1:${port}`;
  // Never leave a managed browser running if this process exits abruptly.
  const killOnExit = () => {
    if (!done) proc.kill();
  };
  process.on('exit', killOnExit);
  let closing: Promise<void> | undefined;
  return {
    httpBase: `http://${hostPort}`,
    browserWsUrl: `ws://${hostPort}${wsPath}`,
    hostPort,
    managed: true,
    description: `managed Chromium (${opts.headless === false ? 'headed' : 'headless'})`,
    exited,
    close() {
      closing ??= (async () => {
        process.off('exit', killOnExit);
        if (!done) {
          proc.kill();
          await Promise.race([exited, sleep(5000)]);
          if (!done) proc.kill('SIGKILL');
        }
        await removeDir(userDataDir);
      })();
      return closing;
    },
  };
}

/**
 * Resolve an existing CDP endpoint given as `http://host:port` or
 * `ws://host:port/devtools/browser/<id>`.
 */
export async function attachUpstream(endpoint: string): Promise<Upstream> {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new BrowserLaunchError(`--upstream-cdp must be an http:// or ws:// URL (got "${endpoint}")`);
  }
  const noop = async () => undefined;
  if (url.protocol === 'ws:' || url.protocol === 'wss:') {
    let httpBase: string | null = `${url.protocol === 'wss:' ? 'https' : 'http'}://${url.host}`;
    try {
      const r = await fetch(`${httpBase}/json/version`, { signal: AbortSignal.timeout(3000) });
      if (!r.ok) httpBase = null;
    } catch {
      httpBase = null;
    }
    return { httpBase, browserWsUrl: url.href, hostPort: url.host, managed: false, description: `upstream ${url.href}`, close: noop };
  }
  if (url.protocol === 'http:' || url.protocol === 'https:') {
    const base = `${url.protocol}//${url.host}`;
    let info: { webSocketDebuggerUrl?: string };
    try {
      const r = await fetch(`${base}/json/version`, { signal: AbortSignal.timeout(5000) });
      info = (await r.json()) as { webSocketDebuggerUrl?: string };
    } catch (e) {
      throw new BrowserLaunchError(`cannot reach upstream CDP at ${base}/json/version: ${(e as Error).message}`);
    }
    if (!info.webSocketDebuggerUrl) throw new BrowserLaunchError(`${base}/json/version did not return webSocketDebuggerUrl`);
    const ws = new URL(info.webSocketDebuggerUrl);
    return { httpBase: base, browserWsUrl: ws.href, hostPort: ws.host, managed: false, description: `upstream ${base}`, close: noop };
  }
  throw new BrowserLaunchError(`--upstream-cdp must be an http:// or ws:// URL (got "${endpoint}")`);
}
