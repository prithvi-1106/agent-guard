# Agent Guard — Founder Board Review (`/founder-board`)

**Date:** December 25, 2026  
**Proposal:** Agent Guard v1 — Python-stdlib-only local CLI security proxy for solo devs & small teams (Antigravity, Claude Code, Cursor + MCP), featuring (1) `.env.real` fake-key secret vaulting + last-millisecond injection + stdout/stderr scrubbing, and (2) `[A]llow / [B]lock` risky-action pause button.

---

## 1. Board Member Critiques

### Seat 1: Product & Developer Experience (DX)
**Verdict: Conditional Go — cut Feature #2's scope in half.**

- **The Good:** "Fake-key `.env.real` vaulting" is an *instant* aha-moment for any developer who has watched Claude Code or Cursor accidentally `cat .env` into context or print a Stripe/OpenAI key into terminal output.
- **The Bad:** Every major coding agent (Claude Code, Cursor, Antigravity) **already** ships an `[A]llow / [B]lock` permission prompt. Developers are drowning in approval fatigue. If Agent Guard adds a *second* layer of `[A]llow / [B]lock` prompts for shell commands and MCP tools, users will disable it within 10 minutes.
- **What Must Change:** Do not market "a pause button for risky commands." Market **auto-allowing safe workflows without leaking secrets**, and **only** pause on:
  1. A fake secret being sent to an **unrecognized outbound domain** (exfiltration attempt).
  2. High-blast-radius irreversible actions (`DROP TABLE`, `rm -rf` outside repo, reading `.env.real` directly).
  3. Everything else should be silent so the dev feels *fewer* interruptions, not more.

---

### Seat 2: Security & Systems Architecture
**Verdict: High Technical Risk — "Python stdlib only" will fight you on HTTPS & stdio.**

- **The Elephant in the Room (HTTPS MITM):** If the AI runs `curl -H "Authorization: Bearer FAKE_STRIPE_KEY" https://api.stripe.com/v1/charges`, the traffic is TLS-encrypted. To swap `FAKE_STRIPE_KEY` for the real key "at the last millisecond" *and* inspect unknown outbound URLs, your proxy **must terminate TLS (MITM)** using a local root CA (`HTTPS_PROXY` + `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS`).
  - Python's standard library (`http.server` + `ssl`) has **no built-in async TLS MITM proxy**, **no HTTP/2**, and **no `CONNECT` tunnel + per-host cert signing** out of the box—you can't even generate a signed leaf cert in Python stdlib without shelling out to `openssl`!
  - Furthermore, many CLI binaries (Go tools, Rust tools, `uv`, `node` unless `NODE_EXTRA_CA_CERTS` is set) ignore custom CA bundles or fail TLS verification.
- **The Stdio MCP Trap:** If Agent Guard wraps a local stdio MCP server (`npx @modelcontextprotocol/server-postgres` or `github-mcp`), the MCP server itself often needs the *real* secret in its environment to connect to Postgres/GitHub. If the MCP server has the real secret, Agent Guard must:
  1. Scrub the real secret from **all** MCP JSON-RPC responses, stdout, and stderr (including base64/URL-encoded variants if you want real security, though plain + common encodings is fine for v1).
  2. Prevent the agent from calling a shell tool (`env`, `ps`, `cat /proc/...`) to read the child MCP process's environment.
- **Bypass Reality:** If the AI runs inside the same user account as `.env.real`, a shell command can read `.env.real` directly unless Agent Guard actually intercepts *all* shell execution (or `.env.real` is encrypted/readable only by the proxy). Don't claim "unbreakable sandbox" if it's a local wrapper; frame it honestly as **guardrails against accidental leaks, prompt injection, and reckless commands**.

---

### Seat 3: Go-To-Market (GTM) & Positioning
**Verdict: Crowded as an "MCP Gateway", Viable as a "Zero-Config `.env` Shield".**

- **Don't compete on "MCP Gateway":** Docker MCP Gateway, ToolHive, Infisical Agent Vault, AgentSecrets, Peta, and MintMCP already own that phrase. You will lose an SEO/HN comparison if you lead with "MCP Gateway."
- **Your Distribution Wedge:** `uvx agent-guard` or `pipx install agent-guard` -> `agent-guard init` -> generates `.env.real` + fake `.env` + wraps your MCP config / shell in **30 seconds**, with **zero Docker, zero cloud account, zero API keys**.
- **Team Monetization Reality:** Solo devs won't pay for this. Small dev teams (5–30 devs) *will* pay later for:
  - Shared encrypted `.env.real` / team policy rules (e.g., "nobody's agent can hit prod DB or unknown domains").
  - Central audit log of what secrets agents used and what commands were blocked.
  - CI/PR check ensuring `.env.real` never gets committed.

---

## 2. Blunt Board Decision

| Dimension | Score (1–5) | Board Note |
| :--- | :---: | :--- |
| **Problem Urgency** | 5 / 5 | Devs pasting `.env` keys into AI context & agents running destructive commands is a daily, visceral pain. |
| **Differentiation (as pitched)** | 2 / 5 | "MCP gateway + pause button" is already crowded (Infisical Agent Vault, AgentSecrets, Peta, Docker, native Claude/Cursor). |
| **Differentiation (narrowed wedge)** | 4 / 5 | **Zero-dependency local `.env.real` fake-token swapper across BOTH shell + stdio MCP** with exfiltration-only pausing is genuinely underserved. |
| **Technical Feasibility (stdlib only)** | 2 / 5 | Pure Python stdlib without `openssl` subprocess or a tiny TLS helper will break on real-world HTTPS/HTTP2 APIs. |

---

## 3. The #1 Risk Your Weekend Demo Must Prove

**Can a stdlib-only local proxy reliably intercept HTTPS + stdio MCP traffic, swap a fake `.env` token for the real key, and scrub the real key from responses—without breaking `curl`, `node`, `python`, or `claude`/`cursor`?**

If your weekend demo only works on plain `http://localhost` or a toy mock script, the architecture is a mirage. Your weekend demo **must** prove one end-to-end real-world flow:
1. `.env` contains `OPENAI_API_KEY=ag_fake_1234` (or `STRIPE_KEY=ag_fake_...`), while `.env.real` holds the real key.
2. You launch Claude Code / Cursor / a real `curl` or Python script *through* `agent-guard`.
3. The agent successfully calls a **real HTTPS API** (e.g., GitHub or OpenAI) using the fake key, receives a real response, and **never** sees the real key in its context, stdout, stderr, or logs.
4. When the agent tries to send that same fake key to `https://evil.example.com` (or runs `cat .env.real` / `DROP TABLE`), `agent-guard` **freezes and prompts `[A]llow / [B]lock`**.

If you nail that 60-second terminal demo—and honestly drop the "pure stdlib" dogma if you need `openssl` or `cryptography` for clean TLS cert generation—you have a real product worth shipping.
