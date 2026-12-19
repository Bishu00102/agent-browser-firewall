import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { Writable } from 'node:stream';

const require = createRequire(import.meta.url);
const abf = require('../dist/index.js');
const { parsePolicy, evaluateRequest, hostMatches, isIpLiteral, PolicyError, POLICY_TEMPLATE, findSensitive, redactSecrets, DEFAULT_SENSITIVE_PATTERNS, Logger } = abf;

const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.c2lnbmF0dXJlLXRlc3Q';

const policy = parsePolicy(`
allowed_domains: [localhost, "*.github.com", 127.0.0.1, api.partner.example]
blocked_domains: ["*.ngrok.io", webhook.site, "requestbin.*"]
protected_actions:
  - DELETE /api/*
  - POST */transfer*
  - { method: POST, path: "*/admin/*", action: block }
trusted_auth_domains: [localhost, api.partner.example]
`);

const req = (over) => evaluateRequest(policy, { method: 'GET', headers: {}, pageOrigin: 'http://localhost:3000', ...over });

describe('domain matching', () => {
  it('matches exact hosts, wildcard subdomains (including the apex) and mid-string globs', () => {
    assert.ok(hostMatches('github.com', '*.github.com'));
    assert.ok(hostMatches('api.github.com', '*.github.com'));
    assert.ok(hostMatches('a.b.github.com', '*.github.com'));
    assert.ok(!hostMatches('evilgithub.com', '*.github.com'));
    assert.ok(hostMatches('requestbin.net', 'requestbin.*'));
    assert.ok(!hostMatches('myrequestbin.net', 'requestbin.*'));
    assert.ok(hostMatches('LOCALHOST', 'localhost'));
    assert.ok(hostMatches('example.com', 'https://example.com:8443/path'));
    assert.ok(hostMatches('::1', '[::1]'));
    assert.ok(hostMatches('anything.test', '*'));
  });

  it('recognises IP literals', () => {
    assert.ok(isIpLiteral('203.0.113.7'));
    assert.ok(isIpLiteral('[::1]'));
    assert.ok(!isIpLiteral('example.com'));
  });
});

describe('policy loading', () => {
  it('applies safe defaults', () => {
    const p = parsePolicy('');
    assert.equal(p.blockCrossOriginExfiltration, true);
    assert.equal(p.stripAuthOnUntrusted, true);
    assert.equal(p.blockRawIpAddresses, true);
    assert.deepEqual(p.allowedDomains, []);
    assert.ok(p.stripHeaders.includes('authorization'));
  });

  it('parses protected actions in string and object form', () => {
    assert.deepEqual(
      policy.protectedActions.map((a) => [a.method, a.pattern, a.action]),
      [['DELETE', '/api/*', 'confirm'], ['POST', '*/transfer*', 'confirm'], ['POST', '*/admin/*', 'block']],
    );
  });

  it('rejects unknown keys, bad types and bad entries with a clear message', () => {
    assert.throws(() => parsePolicy('allowed_domain: [x]'), (e) => e instanceof PolicyError && /unknown key `allowed_domain`/.test(e.message));
    assert.throws(() => parsePolicy('allowed_domains: github.com'), /must be a list/);
    assert.throws(() => parsePolicy('block_cross_origin_exfiltration: "yes"'), /true or false/);
    assert.throws(() => parsePolicy('protected_actions: ["/api/*"]'), /METHOD/);
    assert.throws(() => parsePolicy('protected_actions: ["FETCH /x"]'), /unknown HTTP method/);
    assert.throws(() => parsePolicy('protected_action_mode: ask'), /block" or "confirm/);
    assert.throws(() => parsePolicy('sensitive_patterns: ["(unclosed"]'), /not a valid regular expression/);
    assert.throws(() => parsePolicy('allowed_domains: [a\n  b: c'), /invalid YAML/);
  });

  it('the init template is a valid policy', () => {
    const p = parsePolicy(POLICY_TEMPLATE);
    assert.ok(p.blockedDomains.includes('webhook.site'));
    assert.ok(p.protectedActions.length >= 4);
  });
});

describe('policy engine', () => {
  it('blocks denylisted domains even when they would otherwise be allowed', () => {
    const v = req({ url: 'https://abc123.ngrok.io/collect' });
    assert.equal(v.decision, 'block');
    assert.equal(v.rule, 'blocked_domains');
    assert.equal(v.matched, '*.ngrok.io');
  });

  it('blocks raw IPs unless the exact IP is allowlisted', () => {
    assert.equal(req({ url: 'http://203.0.113.7/x' }).rule, 'raw_ip_address');
    assert.equal(req({ url: 'http://127.0.0.1:5000/x' }).decision, 'allow');
  });

  it('blocks hosts outside allowed_domains', () => {
    const v = req({ url: 'https://attacker.test/steal' });
    assert.equal(v.decision, 'block');
    assert.equal(v.rule, 'allowed_domains');
  });

  it('flags protected actions as confirm or block', () => {
    assert.equal(req({ method: 'DELETE', url: 'http://localhost:3000/api/account' }).decision, 'confirm');
    assert.equal(req({ method: 'post', url: 'http://localhost:3000/bank/Transfer-Funds' }).decision, 'confirm');
    assert.equal(req({ method: 'POST', url: 'http://localhost:3000/x/admin/users' }).decision, 'block');
    assert.equal(req({ method: 'GET', url: 'http://localhost:3000/api/account' }).decision, 'allow');
  });

  it('blocks secrets sent cross-origin in the body, query string or custom headers', () => {
    const body = req({ method: 'POST', url: 'http://127.0.0.1:5000/collect', postData: `stolen=Bearer ${JWT}` });
    assert.equal(body.rule, 'cross_origin_exfiltration');
    assert.match(body.reason, /bearer token in request body/);
    assert.doesNotMatch(JSON.stringify(body), new RegExp(JWT.slice(10)));

    const query = req({ url: `http://127.0.0.1:5000/p.gif?t=${encodeURIComponent(JWT)}` });
    assert.equal(query.rule, 'cross_origin_exfiltration');

    const key = req({ method: 'PUT', url: 'http://127.0.0.1:5000/k', postData: '{"apiKey":"sk-proj-abcdefghijklmnopqrstuvwx"}' });
    assert.equal(key.rule, 'cross_origin_exfiltration');

    const header = req({ url: 'http://127.0.0.1:5000/h', headers: { 'X-Leak': `Bearer ${JWT}` } });
    assert.equal(header.rule, 'cross_origin_exfiltration');
  });

  it('does not flag same-origin traffic, trusted auth domains, clean requests or GET bodies', () => {
    assert.equal(req({ method: 'POST', url: 'http://localhost:3000/api/notes', postData: `Bearer ${JWT}` }).decision, 'allow');
    assert.equal(req({ method: 'POST', url: 'https://api.partner.example/v1', postData: `Bearer ${JWT}` }).decision, 'allow');
    assert.equal(req({ method: 'POST', url: 'http://127.0.0.1:5000/c', postData: 'hello world' }).decision, 'allow');
    assert.equal(req({ method: 'POST', url: 'http://127.0.0.1:5000/c', postData: `Bearer ${JWT}`, pageOrigin: null }).decision, 'allow');
  });

  it('strips credential headers on untrusted domains and keeps them on trusted ones', () => {
    const untrusted = req({ url: 'http://127.0.0.1:5000/x', headers: { Authorization: 'Bearer abc', Accept: '*/*' } });
    assert.equal(untrusted.decision, 'allow');
    assert.equal(untrusted.rule, 'strip_auth_on_untrusted');
    assert.deepEqual(untrusted.stripHeaders, ['Authorization']);
    const trusted = req({ url: 'http://localhost:3000/x', headers: { Authorization: 'Bearer abc' } });
    assert.equal(trusted.stripHeaders, undefined);
  });

  it('ignores non-network schemes', () => {
    assert.equal(req({ url: 'data:text/html,hi' }).decision, 'allow');
    assert.equal(req({ url: 'about:blank' }).decision, 'allow');
  });

  it('allows everything not blocked when allowed_domains is empty', () => {
    const open = parsePolicy('blocked_domains: [webhook.site]');
    assert.equal(evaluateRequest(open, { method: 'GET', url: 'https://example.org/' }).decision, 'allow');
    assert.equal(evaluateRequest(open, { method: 'GET', url: 'https://webhook.site/x' }).decision, 'block');
  });

  it('supports custom sensitive patterns', () => {
    const p = parsePolicy('sensitive_patterns: [{ name: ticket, regex: "tkt_[a-z0-9]{8}" }]');
    const v = evaluateRequest(p, { method: 'POST', url: 'https://other.example/x', postData: 'id=tkt_abcd1234', pageOrigin: 'https://app.example' });
    assert.equal(v.rule, 'cross_origin_exfiltration');
    assert.equal(v.matched, 'ticket');
  });
});

describe('secret detection and redaction', () => {
  it('finds common credential formats', () => {
    const cases = [
      `Bearer ${JWT}`,
      JWT,
      'sk-ant-api03-abcdefghijklmnopqrst',
      'ghp_abcdefghijklmnopqrstuvwxyz0123456789',
      'AKIAABCDEFGHIJKLMNOP',
      'session_id=4f3c2b1a0d9e8f7a6b5c',
      '{"access_token":"abcdefghijkl"}',
    ];
    for (const c of cases) assert.ok(findSensitive([{ location: 'body', text: c }], DEFAULT_SENSITIVE_PATTERNS), c);
    assert.equal(findSensitive([{ location: 'body', text: 'q=weather+in+paris&page=2' }], DEFAULT_SENSITIVE_PATTERNS), undefined);
  });

  it('redacts secrets in logged URLs', () => {
    const out = redactSecrets(`http://x/steal?token=${JWT}`, DEFAULT_SENSITIVE_PATTERNS);
    assert.ok(!out.includes(JWT));
    assert.match(out, /chars\]/);
  });
});

describe('logger', () => {
  it('writes one JSON object per line in jsonl mode and hides ALLOWED by default', () => {
    let text = '';
    const out = new Writable({ write(chunk, _e, cb) { text += chunk; cb(); } });
    const logger = new Logger({ format: 'jsonl', out });
    logger.log({ event: 'request', action: 'BLOCKED', rule: 'allowed_domains', url: 'https://x.test/' });
    logger.log({ event: 'request', action: 'ALLOWED', url: 'https://ok.test/' });
    const lines = text.trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 1);
    assert.equal(lines[0].action, 'BLOCKED');
    assert.ok(lines[0].ts);
  });
});

describe('startFirewall start-up', () => {
  it('gives up, instead of hanging, when the browser accepts the connection but never answers', async () => {
    const { WebSocketServer } = require('ws');
    const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
    await new Promise((r) => wss.on('listening', r));
    const sockets = [];
    wss.on('connection', (ws) => sockets.push(ws)); // accept, then stay silent
    const started = Date.now();
    try {
      await assert.rejects(
        abf.startFirewall({
          policy,
          port: 0,
          upstreamCdp: `ws://127.0.0.1:${wss.address().port}/devtools/browser/x`,
          startTimeoutMs: 500,
        }),
        /timed out after 0\.5s arming network interception/,
      );
      assert.ok(Date.now() - started < 10_000);
      await new Promise((r) => setTimeout(r, 100));
      assert.ok(sockets.every((ws) => ws.readyState !== ws.OPEN), 'the stalled connection is closed');
    } finally {
      sockets.forEach((ws) => ws.terminate());
      await new Promise((r) => wss.close(r));
    }
  });
});
