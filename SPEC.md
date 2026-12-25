# Agent Guard — v1 Technical Specification (`SPEC.md`)

**Status:** Draft — Awaiting Approval  
**Target Wedge:** Zero-Docker, zero-account local `.env.real` protection across local shell commands (`curl`, Python, Node, etc.) and stdio MCP servers (`wrap-mcp`), with low prompt fatigue and a real local `HTTPS_PROXY` MITM proxy.

---

## 1. Architecture & File Layout

```text
agent-guard/
├── SPEC.md
├── policy.json              # Default/example policy schema & destructive-action rules
├── vault.py                 # .env.real <-> .env sync, ag_fake_... token mapping, .gitignore, secret encoders/scrubbers
├── proxy.py                 # Ephemeral 127.0.0.1:0 HTTP/HTTPS MITM proxy, local Root CA + cached host leaf certs
├── guard.py                 # Static command/MCP argument inspection, .env.real/.agent-guard hard blocks, destructive rules, interactive freeze prompt
├── cli.py                   # CLI entrypoint: init, wrap-cmd, wrap-mcp, doctor
└── tests/
    └── test_guard.py        # Unit tests + real-HTTPS, blocked-exfil, and blocked-.env.real integration tests
```

Runtime state directory (created by `init`, gitignored):
```text
.agent-guard/
├── ca.crt                   # Local Root CA certificate (PEM)
├── ca.key                   # Local Root CA private key (0600 on POSIX)
├── certs/                   # Cached per-host leaf certs & keys (<host>.crt, <host>.key)
└── tokens.json              # Persisted KEY_NAME -> ag_fake_<id> mapping + .env.real mtime/hash metadata
```

**Design invariant:** Real secret values live **only** in `.env.real` (and in-memory inside `vault.py` / `proxy.py` / `wrap-*` scrubber while a wrapped process is running). Real secrets are **never** written to `.env`, `.agent-guard/tokens.json`, `policy.json`, `stdout`, or `stderr`.

---

## 2. Secret Vault, Fake Token Mapping & Scrubber (`vault.py`)

### 2.1 `.env.real` -> `.env` & `.agent-guard/tokens.json`
1. **Initialization (`agent-guard init`):**
   - Reads `.env.real` (if present; if missing, creates a template or warns in `doctor`).
   - Parses `KEY=VALUE` pairs (ignoring comments `#` and blank lines, stripping matching surrounding quotes `'...'` or `"..."` on values).
   - Generates a deterministic/persisted fake token per key in `.agent-guard/tokens.json`:
     - Format: `ag_fake_<key_slug>_<random_hex_12>` (e.g., `ag_fake_openai_api_key_a1b2c3d4e5f6`), stored as `{"KEY_NAME": "ag_fake_..."}`.
     - If `KEY_NAME` already exists in `.agent-guard/tokens.json`, preserve its existing `ag_fake_...` token so references stay stable across runs.
   - Writes `.env` containing `KEY_NAME=ag_fake_...` for every key in `.env.real` (preserving non-secret comments/structure where practical, or clean `KEY=ag_fake_...` lines).
   - Appends `.env.real` and `.agent-guard/` to `.gitignore` if not already present.
   - Creates `policy.json` if missing (with default destructive rules and empty `secret_hosts` / `default_allowed_hosts: []`).
   - Generates `.agent-guard/ca.crt` and `.agent-guard/ca.key` if missing.
2. **Auto-sync on `wrap-cmd` / `wrap-mcp`:**
   - Before launching the child process, compares `.env.real` hash/mtime against `.agent-guard/tokens.json` metadata. If `.env.real` changed, automatically re-syncs `.agent-guard/tokens.json` and `.env` before spawning.
3. **Child Environment Injection:**
   - `wrap-cmd` and `wrap-mcp` inject every `KEY_NAME=ag_fake_...` from `.agent-guard/tokens.json` into the child process environment (overriding any real value if present in parent env), ensuring the child process and MCP server **only ever see `ag_fake_...`**.

### 2.2 Secret Swap (Proxy Outbound) & Allowlist
- Real secrets are swapped **only** inside `proxy.py` on **HTTPS** (`CONNECT`-terminated TLS) requests when:
  1. An `ag_fake_...` token appears in the request target/path/query, headers, or body.
  2. The `CONNECT` target hostname matches the `Host` header (rejecting spoofed `Host` headers).
  3. The target hostname is allowlisted for **that specific secret key** in `policy.json` (`secrets.<KEY_NAME>.allowed_hosts`, or `default_allowed_hosts` fallback which defaults to `[]`).
- **Plain HTTP (`http://`) rule:** If any `ag_fake_...` token is detected in a plain unencrypted `http://` request, `proxy.py` **hard-blocks** the request with `403 Forbidden` (never swaps real secrets over unencrypted HTTP, even if the host is allowlisted). Plain HTTP requests with *no* `ag_fake_...` pass through normally.

### 2.3 Output & Response Scrubbing (Defense in Depth)
All HTTP response bodies (decompressed if `gzip`/`deflate`), HTTP response headers, child `stdout`, and child `stderr` are scrubbed for any real secret `S` (skipping empty/trivial values `< 4` chars to avoid false positives, or configurable min length) using `REDACTION_MARKER = "[REDACTED_BY_AGENT_GUARD]"`:
1. **Raw value:** `S`
2. **URL-encoded:** `urllib.parse.quote(S, safe="")` and `urllib.parse.quote_plus(S)`
3. **Base64 variants:**
   - Standard Base64 (`base64.b64encode(S.encode())`) with and without trailing `=` padding.
   - URL-safe Base64 (`base64.urlsafe_b64encode(S.encode())`) with and without trailing `=` padding.
4. **Injected header & Basic-auth echoes (e.g., `httpbin.org/anything`):**
   - Whenever `proxy.py` swaps a fake token into an outgoing header (e.g., `Authorization: Bearer <real>` or `Authorization: Basic <b64>`), that exact sent header value is added to the per-request scrub set.
   - Additionally, responses/output are scanned for `Basic <base64_token>` patterns; each candidate is Base64-decoded and if it contains any real secret `S` (e.g., `user:S`), the `Basic <base64_token>` (or `<base64_token>`) is replaced with `[REDACTED_BY_AGENT_GUARD]`.
5. **Streaming / Rolling-Window Scrubbing:**
   - For streaming HTTP responses (`Transfer-Encoding: chunked` or `text/event-stream`), `proxy.py` maintains a rolling tail buffer of size `max_pattern_len - 1` bytes so chunks stream live without buffering the entire response while still catching secrets split across chunk boundaries.
   - For `wrap-mcp` `stdout`, scrubbing runs **strictly line-by-line** (`\n`-delimited UTF-8 JSON-RPC), scrubbing/flushing any partial buffer on EOF. `REDACTION_MARKER` contains no unescaped quotes or newlines so valid JSON-RPC framing is preserved.

---

## 3. Local Root CA & Ephemeral `HTTPS_PROXY` MITM (`proxy.py`)

### 3.1 Certificate Generation (`cryptography` primary, `openssl` CLI fallback)
- **Root CA:** Generated once on `init` (4096-bit or 2048-bit RSA / ECDSA P-256, `CA:TRUE`, 10-year validity) and saved to `.agent-guard/ca.crt` and `.agent-guard/ca.key` (with owner-only `0o600` permissions on Linux/macOS).
  - Primary: Python `cryptography` library (`cryptography.x509`).
  - Fallback: System `openssl` CLI (`subprocess.run(["openssl", ...])`) if `cryptography` is not installed.
- **Cached Per-Host Leaf Certs:**
  - On `CONNECT <host>:<port>`, `proxy.py` checks `.agent-guard/certs/<safe_host>.crt` (protected by a per-host lock).
  - If missing or expired, generates a leaf cert signed by `ca.crt`/`ca.key` with `SAN = DNS:<host>` (or `IP:<host>` if IP literal), `keyUsage = digitalSignature, keyEncipherment`, `extendedKeyUsage = serverAuth`, and caches it on disk.

### 3.2 Ephemeral Proxy Lifecycle & Env Injection
- Both `wrap-cmd` and `wrap-mcp` start an in-process threaded `proxy.py` server bound to `127.0.0.1:0` (OS-assigned ephemeral port).
- Zero background daemon state, zero port conflicts; the proxy shuts down cleanly when the wrapped child exits.
- Injected proxy & CA environment variables:
  - `HTTP_PROXY=http://127.0.0.1:<port>`
  - `HTTPS_PROXY=http://127.0.0.1:<port>`
  - `http_proxy=http://127.0.0.1:<port>`
  - `https_proxy=http://127.0.0.1:<port>`
  - `SSL_CERT_FILE=<abs_path>/.agent-guard/ca.crt`
  - `CURL_CA_BUNDLE=<abs_path>/.agent-guard/ca.crt`
  - `REQUESTS_CA_BUNDLE=<abs_path>/.agent-guard/ca.crt`
  - `NODE_EXTRA_CA_CERTS=<abs_path>/.agent-guard/ca.crt`
  - `NODE_USE_ENV_PROXY=1` (enables Node 22.21+/24+ native `fetch` proxy support without a `NODE_OPTIONS` preload script).

### 3.3 HTTP/1.1 MITM Flow
1. Client sends `CONNECT host:port HTTP/1.1`.
2. Proxy replies `HTTP/1.1 200 Connection Established` and wraps the client socket with `ssl.SSLContext` using the cached leaf cert for `host` (advertising `http/1.1` ALPN in v1).
3. Proxy reads decrypted HTTP/1.1 request(s) on the tunnel:
   - Verifies `Host` header matches `host` (rejects with `403` if mismatched).
   - Forces `Accept-Encoding: identity` on the upstream request (with `gzip`/`deflate` decompression fallback on response if upstream ignores it).
   - Scans request line, headers, and body for `ag_fake_...` tokens:
     - **No `ag_fake_...` found:** Forwards request silently to upstream `https://host:port` with zero prompts.
     - **`ag_fake_...` found & host allowlisted for that key:** Swaps `ag_fake_...` -> real secret, forwards to upstream, scrubs response headers & body (rolling window for streams).
     - **`ag_fake_...` found & host NOT allowlisted:**
       - In `wrap-mcp` or non-TTY `wrap-cmd`: **Fail closed** immediately with `HTTP/1.1 403 Forbidden` (JSON/text error body) and structured `stderr` log.
       - In interactive TTY `wrap-cmd`: Freezes the request (serialized via terminal prompt lock) and prompts `[A]llow once / [P]ermanently allow / [B]lock` (default `Block` on Enter/EOF/Ctrl+C). `P` atomically updates `policy.json` to add `host` to that specific key's `allowed_hosts`.

---

## 4. Guardrails, Stdio MCP & Cross-Platform Rules (`guard.py`, `policy.json`)

### 4.1 `.env.real` & `.agent-guard/` Hard Block (No Override Prompt)
- Evaluated on:
  - `wrap-cmd` command string (including chained/wrapped subcommands split on `&&`, `||`, `;`, `|`, `sh -c`, `bash -c`, `cmd /c`, `powershell -c`).
  - `wrap-mcp` incoming `tools/call` JSON-RPC arguments on `stdin`.
- **Hard-blocked (even in interactive TTY mode):**
  1. Any reference to `.env.real` or `.agent-guard` anywhere in the command/arguments (case-insensitive, handling `./`, `../`, Windows `\`, quotes, and one-liners like `python -c "open('.env.real')"` or `curl -d @.env.real`).
  2. Glob/wildcard patterns like `.env*` or `.env.?*` when paired with read/search/copy/archive/upload commands (`cat`, `head`, `tail`, `less`, `more`, `grep`, `rg`, `cp`, `mv`, `tar`, `zip`, `curl`, `wget`, `type`, `Get-Content`, `Select-String`, `Copy-Item`).
- **Explicitly allowed:** Plain `.env`, `.env.example`, `.env.sample`.

### 4.2 Cross-Platform Destructive-Action Rules (Low Prompt Fatigue)
Routine dev commands (`rm -rf ./dist`, `git status`, `git commit`, `npm test`) run with **zero prompts**.  
Only high-blast-radius patterns (configurable in `policy.json`) trigger a freeze:
- **Linux / macOS:**
  - `rm -rf` / `rm -fr` targeting `/`, `~`, `$HOME`, `..`, `*`, or `.`
  - Disk/device wipes: `mkfs*`, `dd ... of=/dev/*`, `wipefs`, `shred /dev/*`
  - `chmod -R 777 /`
  - Remote code pipe-to-shell: `(curl|wget) ... | (sh|bash|zsh)`
  - Destructive git: `git push --force` / `git push -f`, `git reset --hard`, `git clean -fd`
- **Windows (cmd / PowerShell):**
  - `rd /s /q`, `rmdir /s /q`, `del /f /s /q` targeting drive roots (`C:\`, `\`) or `*`
  - `Remove-Item -Recurse -Force` targeting drive roots, `$HOME`, `..`, or `*`
  - `format <drive>`, `diskpart`, `bcdedit`, `reg delete HKLM`
  - PowerShell download-execute: `iex (... irm ...)` / `Invoke-Expression (... Invoke-RestMethod ...)`
- **Local DB CLIs (`psql`, `sqlite3`, `mysql`):**
  - `DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`, and `DELETE FROM <table>` with no `WHERE` clause.

**Behavior on match:**
- `wrap-cmd` (interactive TTY): Freeze and prompt `[A]llow once / [B]lock` (default `Block`, never permanently allow).
- `wrap-cmd` (non-TTY): Fail closed immediately with non-zero exit code and structured `stderr` error.
- `wrap-mcp` (`tools/call` args): Do **not** forward to the MCP server; return a JSON-RPC error response matching the request `id` on `stdout` and log the block event to `stderr`.

### 4.3 `wrap-mcp` Stdio Framing
- `stdin` (MCP client -> server): Read newline-delimited JSON-RPC. Keep `ag_fake_...` tokens intact; inspect `tools/call` arguments against `guard.py`. Forward allowed messages as-is; intercept blocked `tools/call` with a JSON-RPC error (`-32001` / policy blocked) using the matching `id`.
- `stdout` (MCP server -> client): Read strictly line-by-line (`\n`-delimited UTF-8), scrub real/encoded secrets via `vault.py`, and forward. Never print Agent Guard banners or prompts to `stdout`.
- `stderr` (MCP server -> client): Scrub real/encoded secrets line-by-line and forward.

---

## 5. CLI Surface (`cli.py`)

Exactly 4 subcommands in v1:
1. `agent-guard init` — Creates `.agent-guard/` (Root CA + `tokens.json`), syncs `.env` from `.env.real`, updates `.gitignore`, creates default `policy.json`.
2. `agent-guard wrap-cmd -- <cmd...>` — Auto-syncs `.env` if `.env.real` changed, runs `guard.py` pre-flight check, starts ephemeral `proxy.py`, injects fake env + proxy/CA vars, runs child, scrubs `stdout`/`stderr`.
3. `agent-guard wrap-mcp -- <cmd...>` — Auto-syncs `.env`, starts ephemeral `proxy.py`, injects fake env + proxy/CA vars, proxies stdio JSON-RPC with `tools/call` inspection and line-by-line `stdout`/`stderr` scrubbing.
4. `agent-guard doctor` — Verifies `cryptography`/`openssl` availability, `.agent-guard/ca.crt` + `ca.key` validity, `policy.json` schema, `.env.real` <-> `.env` sync status, and `.gitignore` entries.

---

## 6. Verification & Weekend Real-HTTPS Test Plan (`tests/test_guard.py`)

1. **Unit Tests:**
   - Vault `.env.real` -> `.env` sync, `tokens.json` persistence, raw/URL/Base64/unpadded-Base64/Basic-auth scrubbing, rolling-window chunk-boundary scrubbing.
   - `guard.py` hard blocks (`.env.real`, `.agent-guard/`, `cat .env*`, `python -c "open('.env.real')"`, `curl -d @.env.real`) vs allowed `.env` / `.env.example`.
   - Cross-platform destructive command rules (Linux, Windows, SQL, chained `echo ok && ...`) vs safe commands (`rm -rf ./dist`, `git status`).
   - `wrap-mcp` stdio JSON-RPC `tools/call` blocking, line-by-line `stdout` scrubbing, and non-TTY fail-closed proxy `403`.
2. **Mandatory Real-HTTPS Verification Tests (against `https://httpbin.org/anything`):**
   - **`curl` real-HTTPS test:** `wrap-cmd -- curl -s -H "Authorization: Bearer $TEST_SECRET" https://httpbin.org/anything` (where `TEST_SECRET` is mapped to `httpbin.org` in `policy.json`). Verifies:
     - `httpbin.org` receives the **real** secret (verified by proxy/echo behavior), AND
     - The echoed response returned to `stdout` has the real secret (and any `Basic`/encoded variant) **scrubbed** to `[REDACTED_BY_AGENT_GUARD]`.
   - **Python real-HTTPS test:** `wrap-cmd -- python3 -c "import os, requests; ..."` (and/or `urllib`) against `https://httpbin.org/anything` using `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE` and `HTTPS_PROXY`, verifying real swap + response scrubbing.
   - **Blocked exfiltration test:** `wrap-cmd -- curl -s -H "Authorization: Bearer $TEST_SECRET" https://example.com` (unlisted domain, non-TTY) fails closed with HTTP `403` and the real secret never leaves.
   - **Blocked `.env.real` read test:** `wrap-cmd -- cat .env.real` fails immediately with non-zero exit code and does not output `.env.real` contents.

---

## 7. v2 Backlog (Out of Scope for v1)
- `NODE_OPTIONS` preload script for Node versions older than 22.21 (`undici` env proxy support).
- `passthrough_hosts` list in `policy.json` for cert-pinned domains.
- Out-of-band interactive approval queue/UI for `wrap-mcp`.
- Brotli (`br`) response decompression.
