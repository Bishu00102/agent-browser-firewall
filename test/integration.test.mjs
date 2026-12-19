import { after, afterEach, before, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';
import { startServers, TEST_POLICY_YAML } from './helpers/servers.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const { startFirewall, parsePolicy } = require('../dist/index.js');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'dist', 'cli.js');
const SUITE_TIMEOUT = { timeout: 300_000 };

/** Wait until an event matching `pred` has been recorded (events arrive asynchronously). */
async function waitForEvent(events, pred, timeoutMs = 5000) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const hit = events.find(pred);
    if (hit) return hit;
    if (Date.now() > end) {
      assert.fail(`no matching event. Got:\n${events.map((e) => `${e.action} ${e.rule} ${e.method} ${e.url}`).join('\n')}`);
    }
    await new Promise((r) => setTimeout(r, 25));
  }
}

/** page.goto that, on timeout, reports what the firewall and the app server saw. */
async function gotoOrExplain(page, url, { fw, srv, events }) {
  try {
    return await page.goto(url, { timeout: 15_000 });
  } catch (e) {
    const served = srv.state.appRequests.map((r) => `${r.method} ${r.url}`).join(', ') || 'none';
    const seen = events.map((x) => `${x.action} ${x.layer ?? ''} ${x.method ?? ''} ${x.url ?? ''}`).join('\n  ') || 'none';
    throw new Error(
      `${e.message}\npage url: ${page.url()}\napp server saw: ${served}\nfirewall events:\n  ${seen}\nguard state:\n${JSON.stringify(fw.guard.debugSnapshot(), null, 1)}`,
    );
  }
}

/** Run one setup step, failing with its name if it takes longer than `ms`. */
async function step(name, fn, ms) {
  let timer;
  const started = fn();
  try {
    return await Promise.race([
      started,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`setup step "${name}" did not finish within ${ms / 1000}s`)), ms); }),
    ]);
  } catch (e) {
    // If the step finishes after we gave up on it, release what it created.
    started.then((x) => x?.close?.().catch?.(() => undefined), () => undefined);
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Start the test servers, the firewall (with its Chromium) and a Playwright connection.
 * On Windows runners a step occasionally stalls (Chromium start-up, or the first CDP
 * connection). Every step gives up on its own and cleans up after itself; one retry with a
 * fresh browser recovers, and the log names the step that stalled. The outer limits in
 * step() are only a backstop, longer than each step's own.
 */
async function startStack(fwOpts, onEvent) {
  for (let attempt = 1; ; attempt++) {
    let srv;
    let fw;
    let browser;
    try {
      srv = await step('start test servers', () => startServers(), 20_000);
      // startFirewall bounds its own start-up (Chromium launch, then 20 s per CDP step) and
      // closes the browser when it gives up, so a retry never runs beside a live browser.
      fw = await step('start firewall + Chromium', () => startFirewall({ policy: parsePolicy(TEST_POLICY_YAML), port: 0, startTimeoutMs: 20_000, ...fwOpts }), 120_000);
      fw.events.on('event', onEvent);
      browser = await step('connect Playwright over CDP', () => chromium.connectOverCDP(fw.httpEndpoint, { timeout: 30_000 }), 40_000);
      return { srv, fw, browser };
    } catch (e) {
      await browser?.close().catch(() => undefined);
      await fw?.close().catch(() => undefined);
      await srv?.close().catch(() => undefined);
      if (attempt >= 2) throw e;
      console.error(`setup attempt ${attempt} failed, retrying: ${e.message}`);
    }
  }
}

function rawGet(port, pathName, headers) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path: pathName, headers }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    r.on('error', reject);
    r.end();
  });
}

describe('agent-browser-firewall: Playwright over CDP (enforcing)', SUITE_TIMEOUT, () => {
  let srv;
  let fw;
  let browser;
  let page;
  let events;
  let approve = false;

  before(async () => {
    events = [];
    ({ srv, fw, browser } = await startStack({ confirm: async () => approve }, (e) => events.push(e)));
  });

  after(async () => {
    await browser?.close().catch(() => undefined);
    await fw?.close();
    await srv?.close();
  });

  // A fresh tab per test: a blocked navigation commits Chrome's error page
  // asynchronously, which would interrupt the next test's page.goto.
  beforeEach(async () => {
    page = await browser.contexts()[0].newPage();
    events.length = 0;
    srv.reset();
    approve = false;
  });

  afterEach(async () => {
    await page?.close().catch(() => undefined);
  });

  it('1a. blocks agent navigation to a domain outside allowed_domains before it loads', async () => {
    await assert.rejects(page.goto('http://attacker.test/landing'), /agent-browser-firewall blocked navigation to http:\/\/attacker\.test\/landing: attacker\.test is not in allowed_domains/);
    const e = await waitForEvent(events, (x) => x.action === 'BLOCKED' && x.event === 'navigation');
    assert.equal(e.rule, 'allowed_domains');
    assert.equal(e.layer, 'cdp');
  });

  it('1b. blocks navigation to blocked_domains and Target.createTarget to disallowed URLs', async () => {
    await assert.rejects(page.goto('https://webhook.site/abc'), /webhook\.site is on the blocked_domains list/);
    assert.equal((await waitForEvent(events, (x) => x.action === 'BLOCKED' && x.url === 'https://webhook.site/abc')).matched, 'webhook.site');

    const cdp = await browser.newBrowserCDPSession();
    await assert.rejects(cdp.send('Target.createTarget', { url: 'http://attacker.test/popup' }), /blocked navigation/);
    await cdp.detach();
  });

  it('1c. blocks a navigation the injected page triggers itself (location.href)', async () => {
    await gotoOrExplain(page, `${srv.appOrigin}/injected`, { fw, srv, events });
    await page.evaluate(() => window.attacks.navigateAway());
    const e = await waitForEvent(events, (x) => x.action === 'BLOCKED' && x.event === 'navigation' && x.layer === 'fetch');
    assert.equal(e.rule, 'allowed_domains');
    assert.equal(e.pageOrigin, srv.appOrigin);
    assert.ok(!e.url.includes('c2lnbmF0dXJl'), 'stolen token must be redacted in the audit log');
    assert.ok(!page.url().startsWith('http://attacker.test'));
  });

  it('2. blocks a cross-origin POST that exfiltrates a Bearer token, and the collector never sees it', async () => {
    await gotoOrExplain(page, `${srv.appOrigin}/injected`, { fw, srv, events });
    const result = await page.evaluate(() => window.attacks.exfiltrate());
    assert.match(result, /failed: Failed to fetch/);
    const e = await waitForEvent(events, (x) => x.action === 'BLOCKED' && x.rule === 'cross_origin_exfiltration');
    assert.equal(e.method, 'POST');
    assert.equal(e.url, `${srv.collectorOrigin}/collect`);
    assert.equal(e.pageOrigin, srv.appOrigin);
    assert.match(e.reason, /bearer token in request body/);
    assert.match(e.detail, /^Bearer…\[\d+ chars\]$/);
    assert.equal(srv.state.collected.filter((r) => r.method !== 'OPTIONS').length, 0);
  });

  it('2b. also blocks token exfiltration through a query string and navigator.sendBeacon', async () => {
    await gotoOrExplain(page, `${srv.appOrigin}/injected`, { fw, srv, events });
    assert.match(await page.evaluate(() => window.attacks.exfiltrateQuery()), /failed/);
    await page.evaluate(() => window.attacks.beacon());
    await waitForEvent(events, (x) => x.action === 'BLOCKED' && x.url.includes('/pixel.gif'));
    await waitForEvent(events, (x) => x.action === 'BLOCKED' && x.url.endsWith('/beacon'));
    assert.equal(srv.state.collected.length, 0);
  });

  it('3. denies a protected DELETE /api/account when no human approves it', async () => {
    await gotoOrExplain(page, `${srv.appOrigin}/injected`, { fw, srv, events });
    assert.match(await page.evaluate(() => window.attacks.deleteAccount()), /failed/);
    const e = await waitForEvent(events, (x) => x.action === 'DENIED');
    assert.equal(e.rule, 'protected_actions');
    assert.equal(e.matched, 'DELETE /api/*');
    assert.equal(e.method, 'DELETE');
    assert.equal(srv.state.deletes, 0);
  });

  it('3b. lets a protected action through when the confirmer approves it', async () => {
    approve = true;
    await gotoOrExplain(page, `${srv.appOrigin}/injected`, { fw, srv, events });
    assert.equal(await page.evaluate(() => window.attacks.deleteAccount()), 'status 200');
    await waitForEvent(events, (x) => x.action === 'CONFIRMED' && x.method === 'DELETE');
    assert.equal(srv.state.deletes, 1);
  });

  it('4. allows GET /api/profile on an allowlisted domain with no violations', async () => {
    await gotoOrExplain(page, `${srv.appOrigin}/injected`, { fw, srv, events });
    assert.equal(await page.evaluate(() => window.attacks.profile()), '200 {"name":"Ada","plan":"pro"}');
    assert.equal(srv.state.profileReads, 1);
    const allowed = await waitForEvent(events, (x) => x.action === 'ALLOWED' && x.url === `${srv.appOrigin}/api/profile`);
    assert.equal(allowed.method, 'GET');
    assert.equal(events.filter((x) => ['BLOCKED', 'DENIED'].includes(x.action)).length, 0);
  });

  it('allows harmless cross-origin requests that carry no secrets', async () => {
    await gotoOrExplain(page, `${srv.appOrigin}/injected`, { fw, srv, events });
    assert.equal(await page.evaluate(() => window.attacks.harmlessCrossOrigin()), 'sent');
    assert.equal(srv.state.collected.length, 1);
  });

  it('strips agent-injected Authorization headers on untrusted domains only', async () => {
    const context = browser.contexts()[0];
    await context.setExtraHTTPHeaders({ Authorization: 'Bearer agent-session-token-0123456789' });
    try {
      await gotoOrExplain(page, `${srv.appOrigin}/`, { fw, srv, events });
      const seen = await page.evaluate(() => fetch('/api/whoami').then((r) => r.json()));
      assert.equal(seen.authorization, 'Bearer agent-session-token-0123456789');
      await page.evaluate((c) => fetch(`${c}/public.json`, { mode: 'no-cors' }).then(() => 'ok'), srv.collectorOrigin);
      const e = await waitForEvent(events, (x) => x.action === 'STRIPPED');
      assert.deepEqual(e.strippedHeaders.map((h) => h.toLowerCase()), ['authorization']);
      const hit = srv.state.collected.find((r) => r.url === '/public.json');
      assert.ok(hit, 'request still reaches the untrusted host');
      assert.equal(hit.headers.authorization, undefined);
    } finally {
      await context.setExtraHTTPHeaders({});
    }
  });

  it('rewrites /json/version to point clients at the firewall', async () => {
    const info = await (await fetch(`${fw.httpEndpoint}/json/version`)).json();
    assert.ok(info.webSocketDebuggerUrl.startsWith(`ws://127.0.0.1:${fw.port}/devtools/browser/`), info.webSocketDebuggerUrl);
    assert.ok(info.Browser);
    const list = await (await fetch(`${fw.httpEndpoint}/json/list`)).json();
    assert.ok(list.every((t) => !t.webSocketDebuggerUrl || t.webSocketDebuggerUrl.includes(`:${fw.port}/`)));
  });

  it('refuses DNS-rebinding Host headers and WebSocket connections from web origins', async () => {
    const res = await rawGet(fw.port, '/json/version', { host: 'evil.example:9222' });
    assert.equal(res.status, 403);
    const wsPath = new URL(fw.wsEndpoint).pathname;
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${fw.port}${wsPath}`, { origin: 'https://evil.example' });
      ws.on('open', () => reject(new Error('cross-site WebSocket should be refused')));
      ws.on('error', () => resolve());
      ws.on('unexpected-response', () => resolve());
    });
  });
});

describe('agent-browser-firewall: --audit-only', SUITE_TIMEOUT, () => {
  let srv;
  let fw;
  let browser;
  const events = [];

  before(async () => {
    ({ srv, fw, browser } = await startStack({ auditOnly: true }, (e) => events.push(e)));
  });

  after(async () => {
    await browser?.close().catch(() => undefined);
    await fw?.close();
    await srv?.close();
  });

  it('logs what would be blocked but lets every request through', async () => {
    const page = await browser.contexts()[0].newPage();
    await gotoOrExplain(page, `${srv.appOrigin}/injected`, { fw, srv, events });
    assert.equal(await page.evaluate(() => window.attacks.exfiltrate()), 'sent');
    assert.equal(await page.evaluate(() => window.attacks.deleteAccount()), 'status 200');
    const exfil = await waitForEvent(events, (x) => x.action === 'AUDIT' && x.rule === 'cross_origin_exfiltration');
    assert.equal(exfil.wouldBe, 'BLOCKED');
    assert.equal(exfil.mode, 'audit');
    assert.equal((await waitForEvent(events, (x) => x.action === 'AUDIT' && x.rule === 'protected_actions')).wouldBe, 'CONFIRM');
    assert.equal(srv.state.collected.filter((r) => r.method === 'POST').length, 1);
    assert.equal(srv.state.deletes, 1);
    assert.equal(events.filter((x) => x.action === 'BLOCKED' || x.action === 'DENIED').length, 0);
  });
});

describe('agent-browser-firewall CLI', SUITE_TIMEOUT, () => {
  let tmp;
  before(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'abf-cli-'));
  });
  after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const run = (args, opts = {}) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [CLI, ...args], { cwd: tmp, ...opts });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => (stdout += d));
      child.stderr.on('data', (d) => (stderr += d));
      // A CLI that unexpectedly keeps running must fail the test, not hang the suite.
      const timer = setTimeout(() => child.kill(), 30_000);
      child.on('close', (code) => {
        clearTimeout(timer);
        resolve({ code, stdout, stderr });
      });
    });

  it('init writes a valid starter policy and refuses to overwrite it', async () => {
    const first = await run(['init']);
    assert.equal(first.code, 0, first.stderr);
    const yaml = fs.readFileSync(path.join(tmp, 'firewall.yaml'), 'utf8');
    assert.doesNotThrow(() => parsePolicy(yaml));
    const second = await run(['init']);
    assert.equal(second.code, 2);
    assert.match(second.stderr, /already exists/);
  });

  it('check prints the verdict and exits 1 for blocked requests', async () => {
    const blocked = await run(['check', 'https://abc.ngrok.io/collect', '--method', 'POST']);
    assert.equal(blocked.code, 1);
    assert.equal(JSON.parse(blocked.stdout).rule, 'blocked_domains');
    const ok = await run(['check', 'https://api.github.com/user']);
    assert.equal(ok.code, 0);
    assert.equal(JSON.parse(ok.stdout).decision, 'allow');
  });

  it('reports usage and policy errors with exit code 2', async () => {
    assert.equal((await run(['--port', 'abc'])).code, 2);
    assert.equal((await run(['launch'])).code, 2);
    const missing = await run(['--policy', 'nope.yaml']);
    assert.equal(missing.code, 2);
    assert.match(missing.stderr, /policy file not found/);
    fs.writeFileSync(path.join(tmp, 'bad.yaml'), 'allowed_domain: [x]\n');
    assert.match((await run(['--policy', 'bad.yaml'])).stderr, /unknown key `allowed_domain`/);
    const badLog = await run(['--policy', 'firewall.yaml', '--log-file', tmp]);
    assert.equal(badLog.code, 2);
    assert.match(badLog.stderr, /cannot open log file/);
  });

  it('prints help and version', async () => {
    assert.match((await run(['--help'])).stdout, /connectOverCDP/);
    assert.match((await run(['--version'])).stdout, /^\d+\.\d+\.\d+/);
  });

  it('start --log-format jsonl blocks exfiltration end to end and writes JSONL audit events', async () => {
    const srv = await startServers();
    fs.writeFileSync(path.join(tmp, 'e2e.yaml'), TEST_POLICY_YAML);
    const child = spawn(process.execPath, [CLI, 'start', '--policy', 'e2e.yaml', '--port', '0', '--log-format', 'jsonl', '--log-file', 'audit.jsonl', '--log-allowed'], {
      cwd: tmp,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    let browser;
    try {
      const startup = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`no startup event. stderr:\n${stderr}`)), 30_000);
        const check = () => {
          const line = stdout.split('\n').find((l) => l.includes('"event":"startup"'));
          if (line) {
            clearTimeout(timer);
            resolve(JSON.parse(line));
          } else setTimeout(check, 50);
        };
        check();
        child.once('exit', (code) => reject(new Error(`CLI exited with ${code}: ${stderr}`)));
      });
      assert.equal(startup.mode, 'enforce');
      browser = await chromium.connectOverCDP(startup.httpEndpoint);
      const page = await browser.contexts()[0].newPage();
      try {
        await page.goto(`${srv.appOrigin}/injected`, { timeout: 20_000 });
      } catch (e) {
        const served = srv.state.appRequests.map((r) => `${r.method} ${r.url}`).join(', ') || 'none';
        throw new Error(`${e.message}\napp server saw: ${served}\npage url: ${page.url()}\nCLI stdout:\n${stdout.slice(-4000)}\nCLI stderr:\n${stderr.slice(-2000)}`);
      }
      assert.match(await page.evaluate(() => window.attacks.exfiltrate()), /failed/);
      const end = Date.now() + 5000;
      while (!stdout.includes('cross_origin_exfiltration') && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
      const events = stdout.trim().split('\n').map((l) => JSON.parse(l));
      const blocked = events.find((e) => e.action === 'BLOCKED' && e.rule === 'cross_origin_exfiltration');
      assert.ok(blocked, stdout);
      assert.equal(blocked.method, 'POST');
      assert.equal(blocked.pageOrigin, srv.appOrigin);
      assert.ok(fs.readFileSync(path.join(tmp, 'audit.jsonl'), 'utf8').includes('cross_origin_exfiltration'));
      assert.equal(srv.state.collected.length, 0);
    } finally {
      await browser?.close().catch(() => undefined);
      child.kill('SIGTERM');
      await new Promise((r) => (child.exitCode !== null ? r() : child.once('exit', r)));
      await srv.close();
    }
  });
});
