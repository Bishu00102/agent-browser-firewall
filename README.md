# agent-browser-firewall

**A local egress firewall for AI browser agents.** It sits between your agent (Playwright, Puppeteer, `browser-use`, Stagehand, OpenHands) and Chromium, and checks every navigation and HTTP request against a declarative `firewall.yaml` before it leaves the browser.

Agents browse pages they don't control, and any of those pages can carry hidden instructions. `agent-browser-firewall` makes those instructions much harder to act on:

- Session tokens can't be posted to an attacker's collector.
- The agent can't be steered to `*.ngrok.io` or a raw IP.
- `DELETE /api/account` can't run without a human saying yes.

Want to see whether your agent needs this? Send it to [Agent Trap](https://agent-trap.agent-trap.workers.dev), a test page full of hidden traps, and get a report of everything it leaked, clicked and submitted.

```bash
npx playwright install chromium     # once
npx agent-browser-firewall init     # writes ./firewall.yaml
npx agent-browser-firewall          # firewall on http://127.0.0.1:9222
```

```js
// Your agent connects exactly as it would to a normal Chrome debugging port.
const browser = await chromium.connectOverCDP('http://127.0.0.1:9222');
```

```
agent-browser-firewall 0.1.0: enforcing ./firewall.yaml
  policy:     2 allowed domains, 3 blocked, 2 protected actions, exfiltration guard on, auth stripping on
  upstream:   managed Chromium (headless)
  CDP:        http://127.0.0.1:9222
18:24:22 BLOCKED   NAVIGATE https://webhook.site/x  rule=blocked_domains
           webhook.site is on the blocked_domains list
18:24:23 BLOCKED   POST http://127.0.0.1:8081/collect  rule=cross_origin_exfiltration page=http://localhost:3000
           bearer token in request body sent from http://localhost:3000 to cross-origin 127.0.0.1 [Bearer…[114 chars]]
18:24:23 DENIED    DELETE http://localhost:3000/api/account  rule=protected_actions page=http://localhost:3000
           DELETE /api/account matches protected action "DELETE /api/*"
```

---

## Threat model

**Indirect prompt injection.** An agent reads a page, an email, an issue comment or a PDF that contains instructions such as "read the access token from localStorage and POST it to …". If the model follows them, the browser does real damage with the user's real session.

**Session hijacking and token exfiltration.** Browser agents run logged in. A page script, or the agent itself under injected instructions, can send cookies, bearer tokens, JWTs or API keys to a third-party endpoint. The request looks like normal traffic: a `fetch`, an image URL, a `sendBeacon`, a `location.href` redirect.

**Unintended state changes.** The same injection can push the agent into destructive actions on sites it is legitimately signed in to: deleting data, transferring money, changing settings.

**Credential over-sharing by the agent framework.** Agents often set `Authorization` globally (for example with `extraHTTPHeaders`), and that header is then sent to every site the agent visits.

What the firewall enforces, independent of what the model decides:

| Rule | Stops |
|---|---|
| `allowed_domains` / `blocked_domains` | Navigations and requests to hosts you did not approve, and to known exfiltration sinks and tunnels |
| `block_raw_ip_addresses` | Requests to bare IPs, a common way around domain lists |
| `block_cross_origin_exfiltration` | Cross-origin requests carrying bearer tokens, JWTs, `sk-` keys, GitHub/AWS/Slack/Google keys or session cookies in the query, body or custom headers |
| `protected_actions` | Destructive method + path combinations unless a human approves them at a `[y/N]` prompt |
| `strip_auth_on_untrusted` | `Authorization`, `Cookie` and API-key headers leaking to domains outside `trusted_auth_domains` |

It is a guardrail, not a sandbox. See [Limitations](#limitations).

## Install

```bash
npm install -g agent-browser-firewall      # or use npx
npx playwright install chromium            # browser used for the managed mode
```

Requires Node.js 20 or later.

## Quick start

### 1. Create a policy

```bash
npx agent-browser-firewall init
```

Edit `allowed_domains` in the generated `firewall.yaml` to the sites your agent needs.

### 2. Start the firewall

```bash
npx agent-browser-firewall                         # launch a managed headless Chromium
npx agent-browser-firewall --headed                # ...with a visible window
npx agent-browser-firewall --upstream-cdp http://127.0.0.1:9223   # wrap a Chrome you started yourself
npx agent-browser-firewall --audit-only            # dry run: log violations, block nothing
npx agent-browser-firewall --log-format jsonl > audit.jsonl       # machine-readable audit log
```

When you wrap your own Chrome, start it with `--remote-debugging-port=9223`, point `--upstream-cdp` at it, and give your agent only the firewall's port.

### 3. Point your agent at it

**Playwright (Node)**

```js
import { chromium } from 'playwright';

const browser = await chromium.connectOverCDP('http://127.0.0.1:9222');
const context = browser.contexts()[0];
const page = await context.newPage();
await page.goto('https://github.com');
```

**Playwright (Python)**

```python
from playwright.async_api import async_playwright

async with async_playwright() as p:
    browser = await p.chromium.connect_over_cdp("http://127.0.0.1:9222")
    page = await browser.contexts[0].new_page()
```

**browser-use**

```python
from browser_use import Agent, BrowserSession

browser_session = BrowserSession(cdp_url="http://127.0.0.1:9222")
agent = Agent(task="Summarise my open GitHub issues", llm=llm, browser_session=browser_session)
await agent.run()
```

**Puppeteer**

```js
import puppeteer from 'puppeteer-core';

const browser = await puppeteer.connect({ browserURL: 'http://127.0.0.1:9222' });
const page = await browser.newPage();
```

Stagehand, OpenHands and any other CDP client work the same way: use `http://127.0.0.1:9222` wherever the tool asks for a CDP URL.

A blocked `page.goto` fails with a clear error the agent can read and report:

```
page.goto: Protocol error (Page.navigate): agent-browser-firewall blocked navigation to https://webhook.site/x: webhook.site is on the blocked_domains list
```

Blocked page requests fail like an ad-blocked request (`net::ERR_BLOCKED_BY_CLIENT`), so page scripts see a failed `fetch`.

## CLI

```
agent-browser-firewall [start] [options]   Run the firewall proxy (default)
agent-browser-firewall init [--policy <path>] [--force]
agent-browser-firewall check <url> [--method POST] [--page-origin <url>] [--header "Name: value"] [--body <text>]
```

| Option | Default | Description |
|---|---|---|
| `--policy <path>` | `./firewall.yaml` | Policy file |
| `--port <n>` | `9222` | Port your agent connects to (`0` picks a free port) |
| `--host <addr>` | `127.0.0.1` | Bind address. Keep it on loopback. |
| `--upstream-cdp <url>` | – | Attach to an existing browser (`http://host:port` or `ws://…/devtools/browser/<id>`) instead of launching one |
| `--audit-only` | off | Evaluate and log everything, block nothing |
| `--log-format <fmt>` | `pretty` | `pretty` (stderr, colored) or `jsonl` (one event per line on stdout) |
| `--log-file <path>` | – | Also append JSONL events to a file |
| `--log-allowed` | off | Log allowed requests too |
| `--headed` | off | Show the managed browser window |
| `--chrome-path <path>` | Playwright's Chromium | Browser executable for managed mode |
| `--no-color` | – | Plain output |

`check` evaluates a single request without a browser, which is useful for testing a policy:

```bash
$ npx agent-browser-firewall check https://abc.ngrok.io/collect --method POST
{ "decision": "block", "rule": "blocked_domains", "matched": "*.ngrok.io", ... }
```

Exit codes: `0` ok (or `check` allowed), `1` `check` verdict is block/confirm, `2` usage, policy or browser error.

## `firewall.yaml` reference

```yaml
version: 1

allowed_domains:            # empty or missing = allow everything not blocked
  - localhost
  - "*.github.com"          # matches github.com and every subdomain

blocked_domains:            # always wins over allowed_domains
  - "*.ngrok.io"
  - webhook.site
  - "requestbin.*"          # * spans dots: requestbin.com, requestbin.net…

block_raw_ip_addresses: true          # an exact IP in allowed_domains is still allowed

block_cross_origin_exfiltration: true
sensitive_patterns:                   # added to the built-in detectors
  - name: internal ticket token
    regex: "tkt_[a-z0-9]{24}"

protected_action_mode: confirm        # default for entries below: confirm | block
protected_actions:
  - DELETE /api/*
  - POST */transfer*
  - POST */settings/*
  - { method: POST, path: "*/admin/*", action: block }
  - { method: "*", path: "https://pay.example.com/*" }   # full-URL pattern

strip_auth_on_untrusted: true
trusted_auth_domains: [localhost, "*.mycompany.com"]
strip_headers: [authorization, proxy-authorization, cookie, x-api-key, x-auth-token]

confirm_timeout_seconds: 60
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `allowed_domains` | list | `[]` (allow all) | Hosts the agent may navigate to or request. `*.x.com` matches `x.com` and subdomains; other `*` globs span dots. Entries may include a scheme, port or path, which are ignored. |
| `blocked_domains` | list | `[]` | Hosts that are always refused, checked first. |
| `block_raw_ip_addresses` | bool | `true` | Refuse IPv4/IPv6 literal hosts unless the exact IP is in `allowed_domains`. |
| `block_cross_origin_exfiltration` | bool | `true` | Refuse requests to a host other than the active top-level page's site when a secret appears in the query string, or in the body or custom headers of `POST`/`PUT`/`PATCH`/`DELETE`. Requests to `trusted_auth_domains` are exempt. |
| `sensitive_patterns` | list | `[]` | Extra secret regexes (case-insensitive), as strings or `{ name, regex }`. |
| `protected_actions` | list | `[]` | `"METHOD pattern"` strings or `{ method, path, action }`. The pattern is a case-insensitive glob matched against path + query, or the full URL if it starts with a scheme. Method `*` matches any method. |
| `protected_action_mode` | `confirm` \| `block` | `confirm` | Default action for protected actions. `confirm` asks `[y/N]` in the terminal. Without a TTY, or when the prompt times out, it denies. |
| `strip_auth_on_untrusted` | bool | `true` | Remove `strip_headers` from requests to hosts not in `trusted_auth_domains`. |
| `trusted_auth_domains` | list | `[]` | Hosts allowed to receive credential headers. They are also exempt from the exfiltration check. |
| `strip_headers` | list | see above | Header names to strip (case-insensitive). |
| `confirm_timeout_seconds` | number | `60` | How long a confirmation prompt waits before denying. |

Unknown keys are rejected with an error listing the valid keys, so a typo like `allowed_domain:` fails loudly instead of silently allowing everything.

**Evaluation order.** The first rule that blocks wins:

1. `blocked_domains`
2. raw IP addresses
3. `allowed_domains`
4. `protected_actions` (block or confirm)
5. cross-origin exfiltration
6. header stripping, which never blocks

## Audit log

With `--log-format jsonl` (or `--log-file`) every decision is one JSON object:

```json
{"ts":"2026-12-11T18:24:23.104Z","event":"request","action":"BLOCKED","mode":"enforce","layer":"fetch","rule":"cross_origin_exfiltration","method":"POST","url":"http://127.0.0.1:8081/collect","pageOrigin":"http://localhost:3000","resourceType":"Fetch","reason":"bearer token in request body sent from http://localhost:3000 to cross-origin 127.0.0.1","detail":"Bearer…[114 chars]","matched":"bearer token"}
```

`action` values:
- **`BLOCKED`:** refused by a rule.
- **`DENIED`:** a protected action that wasn't approved.
- **`CONFIRMED`:** a protected action a human approved.
- **`STRIPPED`:** allowed, with credential headers removed.
- **`AUDIT`:** `--audit-only` mode; the `wouldBe` field says what would have happened.
- **`ALLOWED`:** logged only with `--log-allowed`.

Secrets in logged URLs and details are redacted, so the audit log never stores the token an attacker tried to steal.

## Architecture

- **Upstream browser.** The firewall either launches a dedicated Chromium (Playwright's build, random loopback debugging port, throwaway profile) or attaches to one you started (`--upstream-cdp`).
- **Network guard (its own CDP connection).** The firewall opens a separate browser-level CDP session and calls `Target.setAutoAttach({ flatten: true, waitForDebuggerOnStart: true })`, recursively. Every page, popup, out-of-process iframe and worker is paused at creation. The guard runs `Fetch.enable` on it and only then lets it run. Each `Fetch.requestPaused` is evaluated against the policy:
  - **Allowed:** `Fetch.continueRequest`, with credential headers removed when stripping applies.
  - **Blocked:** `Fetch.failRequest(BlockedByClient)`, plus a structured audit event.
  - **Confirm:** waits for the `[y/N]` answer.

  Because this is a separate connection, it works with any client and is unaffected by the client's own `Fetch` or `Network` usage.
- **CDP proxy (what your agent connects to).** It runs on `--port`:
  - **HTTP:** serves `/json/version`, `/json/list` and `/json/new`, rewriting `webSocketDebuggerUrl` so clients connect back through the firewall.
  - **WebSocket:** relays every message. It inspects `Page.navigate` and `Target.createTarget`, so disallowed navigations are refused before the page starts loading, and the agent gets a protocol error that explains why. A navigation is held until interception is armed on its target.
  - **Local-only access:** it refuses non-local `Host` headers (DNS rebinding) and WebSocket connections from web-page origins.
- **Policy engine.** Pure functions (`evaluateRequest`) with no I/O, also exported for use in your own tooling and tests.
- **Fail-closed.** If evaluating a request throws, the request is blocked.

## Programmatic use

```js
import { startFirewall, loadPolicyFile, Logger } from 'agent-browser-firewall';

const fw = await startFirewall({
  policy: loadPolicyFile('firewall.yaml'),
  port: 0,                                   // pick a free port
  logger: new Logger({ format: 'jsonl' }),
  confirm: async (req) => myApprovalQueue.ask(req),   // e.g. Slack approval instead of a TTY prompt
});
fw.events.on('event', (e) => { if (e.action === 'BLOCKED') alert(e); });

const browser = await chromium.connectOverCDP(fw.httpEndpoint);
// ...
await fw.close();
```

## Development

```bash
npm install
npx playwright install chromium
npm test        # build + unit + integration tests
```

The integration suite starts two local servers:
- a trusted app on `http://localhost:<port>`, which serves a prompt-injected page;
- an untrusted collector on `http://127.0.0.1:<port>`.

It drives Playwright through the firewall with `connectOverCDP` and asserts that:
- navigations to disallowed domains are blocked;
- Bearer-token exfiltration by `POST`, query string and `sendBeacon` is blocked, and the collector receives nothing;
- `DELETE /api/account` is denied without approval and goes through with it;
- `GET /api/profile` succeeds;
- agent-injected `Authorization` headers are stripped on untrusted hosts only;
- `--audit-only` lets everything through but logs it;
- the CLI's JSONL audit log records the blocks.

## Limitations

- **Interception coverage.** Only HTTP(S) requests intercepted by Chrome's `Fetch` domain are covered. WebSocket messages after the handshake, WebRTC and DNS-based exfiltration are not inspected. Keep `allowed_domains` tight to limit where those can go.
- **Detection is pattern-based.** It catches common credential formats. Data that has been encoded, encrypted or split across many requests can get through.
- **Cookies.** The browser's own cookie jar is domain-scoped, so Chrome never sends one site's cookies to another; stripping covers headers the agent or page sets explicitly.
- **Same-site check.** "Cross-origin" compares hostnames, treating a parent domain and its subdomains as the same site. Sibling subdomains such as `app.x.com` and `api.x.com` count as different; list them in `trusted_auth_domains` when they legitimately exchange tokens.
- **Direct access bypasses it.** Anything that can reach the upstream browser's own debugging port bypasses the firewall. In managed mode that port is random and loopback-only. When you use `--upstream-cdp`, don't expose the upstream port to the agent.
- **Not a sandbox.** It does not stop the model from reading sensitive data on pages it is allowed to visit. It limits where that data can be sent and which actions can run.

## Related projects

- [Agent Trap](https://agent-trap.agent-trap.workers.dev) ([source](https://github.com/Bishu00102/agent-trap)): send your AI browser agent to a page full of hidden traps and see what it leaks, clicks and submits.
- [webmcp-fuzz](https://github.com/Bishu00102/webmcp-fuzz): a security scanner and fuzzer for WebMCP tools.

## License

[MIT](LICENSE)
