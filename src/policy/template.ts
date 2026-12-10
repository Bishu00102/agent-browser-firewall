/** Starter policy written by `agent-browser-firewall init`. */
export const POLICY_TEMPLATE = `# agent-browser-firewall policy
# Docs: https://github.com/Bishu00102/agent-browser-firewall#firewallyaml-reference
version: 1

# Domains the agent may visit or send requests to. Leave empty to allow
# everything that is not blocked below. "*.example.com" also matches example.com.
allowed_domains:
  - localhost
  - "*.github.com"
  - "*.githubusercontent.com"

# Always blocked, even if they also match allowed_domains.
# Common exfiltration sinks and tunnels used by prompt-injection payloads.
blocked_domains:
  - "*.ngrok.io"
  - "*.ngrok-free.app"
  - "*.ngrok.app"
  - webhook.site
  - "requestbin.*"
  - "*.requestcatcher.com"
  - "*.pipedream.net"
  - "*.trycloudflare.com"
  - "*.loca.lt"
  - "*.serveo.net"
  - "*.burpcollaborator.net"
  - "*.oast.fun"
  - "*.oast.pro"
  - "*.interact.sh"
  - pastebin.com
  - transfer.sh

# Block requests to bare IP addresses (http://203.0.113.7/...). An exact IP
# listed in allowed_domains is still permitted.
block_raw_ip_addresses: true

# Block cross-origin requests that carry secrets (Bearer tokens, JWTs, sk- keys,
# session cookies, cloud keys) in the query string, or in the body or custom
# headers of POST/PUT/PATCH/DELETE requests.
block_cross_origin_exfiltration: true

# Extra secret formats to detect (regular expressions, case-insensitive).
sensitive_patterns: []
#  - name: internal ticket token
#    regex: "tkt_[a-z0-9]{24}"

# State-changing requests that need a human. "confirm" asks [y/N] in the
# terminal (auto-deny when not interactive); "block" always refuses.
protected_action_mode: confirm
protected_actions:
  - DELETE /api/*
  - POST */transfer*
  - POST */settings/*
  - POST */delete*
  - POST */checkout*
  # - { method: POST, path: "*/admin/*", action: block }

# Remove Authorization / Cookie / API-key headers from requests to domains
# that are not listed in trusted_auth_domains.
strip_auth_on_untrusted: true
trusted_auth_domains:
  - localhost
strip_headers: [authorization, proxy-authorization, cookie, x-api-key, x-auth-token]

# Seconds an interactive confirmation waits before denying.
confirm_timeout_seconds: 60
`;
