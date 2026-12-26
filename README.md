# Agent Guard

**Zero-Docker, zero-account local `.env.real` security proxy & command/MCP wrapper that keeps real API keys out of AI coding agents.**

Agent Guard runs locally as a single Python CLI with no daemon, no cloud account, and no containers. Real secrets stay in `.env.real`; wrapped commands and stdio MCP servers only ever see `ag_fake_...` placeholder tokens. An ephemeral `127.0.0.1` HTTPS proxy swaps fake tokens for real ones only on allowlisted domains, and scrubs echoed or encoded secrets back to `[REDACTED_BY_AGENT_GUARD]`.

---

## How it works

```text
  .env.real (gitignored, real secrets)
       │
       │  agent-guard init / auto-sync
       ▼
  .env + child env  ──►  AI agent / wrapped cmd / stdio MCP server
                         (sees only ag_fake_<slug>_<hex12> tokens)
                                │
                                │  HTTPS_PROXY=http://127.0.0.1:<ephemeral>
                                ▼
                     ┌───────────────────────┐
                     │   Local MITM Proxy    │
                     │  (per-host leaf cert) │
                     └──────────┬────────────┘
                                │
            ┌───────────────────┴───────────────────┐
            │ host allowlisted for THIS key?        │
            ▼ yes (HTTPS only)                      ▼ no (or plain http://)
   Swap ag_fake_... -> real secret      Interactive TTY: [A] / [P] / [B] freeze
   Forward to upstream HTTPS host       Non-TTY / MCP:   fail closed (HTTP 403)
            │
            ▼
   Scrub response headers, body, & streams
   (raw, URL-encoded, Base64, Basic auth)
   ──► [REDACTED_BY_AGENT_GUARD]
            │
            ▼
   stdout / stderr (also rolling-scrubbed)
```

---

## 60-second Quickstart

Requires Python 3.10+. `cryptography` is the primary cert backend (system `openssl` CLI is used as a fallback if `cryptography` isn't installed).

### 1. Install dependency

```bash
pip install cryptography
```

### 2. Initialize vault, local Root CA, and policy

Put your real keys in `.env.real` (for example `OPENAI_API_KEY=sk-...`), then run:

```bash
python cli.py init
```

```text
[Agent Guard] Initialized in /path/to/your-project
  CA cert:    .agent-guard/ca.crt (backend: cryptography)
  CA key:     .agent-guard/ca.key
  policy:     policy.json (created)
  vault sync: 1 key(s) synced to .env
  gitignore:  ensured .env.real and .agent-guard/ in .gitignore
```

`.env` now contains only placeholder tokens:

```env
OPENAI_API_KEY=ag_fake_openai_api_key_a1b2c3d4e5f6
```

### 3. Verify setup with `doctor`

```bash
python cli.py doctor
```

```text
OK    cert backend: preferred=cryptography (cryptography=True, openssl=True)
OK    root CA valid, key mode 0o600
OK    policy.json valid (0 secret rule(s), 12 destructive rule(s))
OK    .env.real <-> .env in sync (1 key(s))
OK    .gitignore protects .env.real and .agent-guard/
```

### 4. Wrap a shell command (`wrap-cmd`)

First time a fake token hits an unlisted HTTPS host in an interactive terminal, Agent Guard freezes the request and asks:

```bash
python cli.py wrap-cmd -- curl -s -H "Authorization: Bearer $OPENAI_API_KEY" https://httpbin.org/anything
```

```text
[Agent Guard] Freeze: Allow secret `OPENAI_API_KEY` to be sent over HTTPS to `httpbin.org` (GET /anything)?
Decision [A]llow once / [P]ermanently allow / [B]lock (default B): P
{
  "headers": {
    "Authorization": "Bearer [REDACTED_BY_AGENT_GUARD]",
    "Host": "httpbin.org"
  },
  "method": "GET",
  "url": "https://httpbin.org/anything"
}
```

- `A` allows this single request.
- `P` atomically adds that host to `secrets.<KEY_NAME>.allowed_hosts` in `policy.json`.
- `B` (default on Enter / EOF / Ctrl+C) blocks the request with `HTTP 403`.
- In non-TTY contexts (CI, piped shells, agent subprocesses), unlisted hosts fail closed immediately with `HTTP 403`.

Requests with **no** `ag_fake_...` tokens pass through with zero prompts.

### 5. Wrap a stdio MCP server (`wrap-mcp`)

```bash
python cli.py wrap-mcp -- npx -y @modelcontextprotocol/server-github
```

In MCP mode:
- `stdin` JSON-RPC `tools/call` arguments are inspected against `.env.real` / `.agent-guard/` hard blocks and destructive rules before reaching the server; blocked calls return a JSON-RPC `-32001` error matching the request `id`.
- `stdout` and `stderr` are scrubbed line-by-line (preserving JSON-RPC framing) using `[REDACTED_BY_AGENT_GUARD]`.
- Unlisted HTTPS hosts strictly fail closed with `HTTP 403` (never prompts on stdin/stdout).
- Proxy and CA env vars (`HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY=1`) are injected automatically into the child process.

---

## Security guarantees

| Protection | How it is enforced |
| --- | --- |
| Real secrets never enter child env or `.env` | `wrap-cmd` and `wrap-mcp` overwrite matching env vars with `ag_fake_...` from `.agent-guard/tokens.json`. Real values exist only in `.env.real` and in memory while running. |
| Per-key HTTPS domain allowlist | Real secrets are swapped only when `CONNECT` target matches the `Host` header, TLS is used, and the hostname is listed in `secrets.<KEY_NAME>.allowed_hosts` (or `default_allowed_hosts`, which defaults to `[]`). |
| Plain HTTP downgrade block | Any `http://` request containing an `ag_fake_...` token is hard-blocked with `403`, even if the hostname is allowlisted. |
| Encoded & echoed secret scrubbing | Proxy responses (with `gzip`/`deflate` decompression fallback), streaming chunks (rolling tail buffer), and child `stdout`/`stderr` are scrubbed for raw, URL-encoded, standard/URL-safe Base64 (padded & unpadded), hex (case-insensitive), `\uXXXX`/`\xXX` unicode-escape, exact injected headers, and decoded `Basic <b64>` auth echoes. |
| `.env.real` & `.agent-guard/` hard block | Commands and MCP `tools/call` args referencing `.env.real`, `.agent-guard/`, or read/upload globs like `cat .env*` are hard-blocked (exit `126` / JSON-RPC `-32001`) with **no override prompt**, even in an interactive TTY. Plain `.env`, `.env.example`, and `.env.sample` remain allowed. |
| Low-fatigue destructive-action rules | Routine commands (`rm -rf ./dist`, `git status`, `npm test`) run unprompted. High-blast-radius patterns (disk wipes, `chmod -R 777 /`, pipe-to-shell, `git reset --hard`, Windows `rd /s /q` / `Remove-Item -Recurse -Force` on roots, `diskpart`, `DROP TABLE`, etc.) freeze for `[A]llow once / [B]lock` (TTY) or fail closed (non-TTY). |
| Local CA key permissions | On POSIX systems, `.agent-guard/ca.key` is created and checked by `doctor` at `0o600`. |

---

## Threat model & honest limitations

Agent Guard is designed to catch **accidental leaks, prompt-injected exfiltration, and careless tool calls** by an agent running inside its wrapper. It is **not** an OS sandbox or hypervisor.

What it **does not** claim to solve:

- **Unwrapped processes:** Anything running outside `wrap-cmd` / `wrap-mcp` runs with your normal user permissions and can read `.env.real` directly.
- **Same-UID adversarial code:** A hostile script running inside the wrapper with full shell access could deliberately bypass static command checks (e.g., constructing the filename `.env.real` dynamically at runtime via hex/Base64/string concat in Python or reading it via a custom script) or ignore `HTTPS_PROXY`. Static inspection blocks common direct/chained patterns, not arbitrary code execution.
- **Cert-pinned or proxy-ignoring clients:** Clients that ignore `HTTPS_PROXY` / `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`, or pin upstream certificates, will either bypass the proxy (failing to swap fake tokens, so they only have useless `ag_fake_...` strings) or fail TLS handshake.
- **Older Node.js versions:** Native `fetch` proxy support via `NODE_USE_ENV_PROXY=1` requires Node 22.21+ / 24+. Older Node runtimes without a preload script won't honor `HTTPS_PROXY` for `fetch`.
- **HTTP/2 & Brotli:** The local MITM proxy negotiates `http/1.1` ALPN and handles `identity`/`gzip`/`deflate`. Upstream Brotli (`br`) responses are not decompressed in v1 (though upstream is sent `Accept-Encoding: identity`).
- **Authorized-host abuse:** If you allowlist `api.example.com` for `API_KEY`, Agent Guard cannot tell a legitimate request to `api.example.com` from a malicious prompt-injected request to that same host (for example, exfiltrating the key into a public resource via an authenticated API endpoint).
- **MCP interactive approval:** `wrap-mcp` has no out-of-band approval UI in v1; unlisted hosts always fail closed with `HTTP 403` and must be pre-allowlisted in `policy.json`.

---

## Testing

Run the full suite (unit tests and integration tests covering vault sync, encoding scrubbers, rolling chunk boundaries, hard blocks, destructive rules, MCP stdio framing, and proxy behavior):

```bash
python -m unittest discover -s tests -v
```

All 103 tests and live Windows HTTPS verification pass on v1.