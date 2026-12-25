# Agent Guard — Competitive Landscape (`/founder-competitors`)

**Date:** December 25, 2026  
**Target Idea:** **Agent Guard** — A lightweight, Python-stdlib-only local CLI security proxy for solo devs and small teams using AI coding agents (Antigravity, Claude Code, Cursor) + MCP servers, combining (1) fake-key `.env.real` secret vaulting + last-millisecond injection + log/stdout/stderr scrubbing, and (2) a risky-action `[A]llow / [B]lock` pause button for MCP and shell commands.

---

## 1. The Market Reality in Late 2026

The "MCP gateway + agent security" space exploded across 2025–2026. If you pitch Agent Guard as *"an MCP security proxy with secret management and human-in-the-loop approvals,"* you are walking into a crowded market with well-funded OSS and enterprise players.

Competitors split into **four distinct buckets**:

| Category | Key Players | What They Cover Well | Where They Fall Short for Solo Devs |
| :--- | :--- | :--- | :--- |
| **1. Agent Credential Proxies** | **Infisical Agent Vault**, **AgentSecrets** (`The-17/agentsecrets`), **Peta** | Keeping real API keys out of LLM context; injecting credentials at the HTTP/MCP/DB proxy boundary; domain allowlisting | Require running Infisical's platform/certs, Go/Node toolchains, or multi-component web consoles (`Peta Core` + `Console` + `Desk`) |
| **2. Local/OSS MCP Gateways** | **Docker MCP Gateway**, **ToolHive** (Stacklok), **Lasso MCP Gateway** | Running MCP servers in isolated containers; injecting container env secrets; scanning MCP traffic for tool poisoning | Container/K8s-heavy (`Docker`, `ToolHive`) or API-key-gated (`Lasso`); blind to **non-MCP shell commands** (`bash`, `curl`, `psql`) |
| **3. Enterprise MCP Gateways** | **MintMCP**, **Obot**, **Bifrost** (Maxim), **ContextForge** (IBM), **TrueFoundry**, **Lunar.dev MCPX**, **Composio** | Org-wide OAuth 2.1, SOC 2, Cedar/RBAC policies, K8s routing, SIEM audit trails | Massive infra overhead; built for platform/security teams, not a solo dev running Cursor/Claude Code on a laptop |
| **4. Native Agent Sandboxes & Hooks** | **Claude Code** (`bubblewrap`/`Seatbelt`, `PreToolUse` hooks), **Cursor Sandbox**, **Antigravity** | Native `[A]llow / [B]lock` prompts, filesystem/network sandboxing, command allowlists | **No fake-key secret vaulting.** If `.env` is readable, the agent can leak it; if `.env` is blocked, the agent can't test APIs or run migrations |

---

## 2. Deep Dive on Direct Competitors

### A. Infisical Agent Vault (`Infisical/agent-vault`)
- **What it does:** Open-source HTTP credential proxy and vault built specifically for AI agents (including a dedicated Claude Code guide). Agents route HTTP APIs, MCP servers, DBs, and SSH through a proxy that injects real credentials on the way out. `infisical agent-vault run` handles local TLS certificate trust.
- **Overlap with Agent Guard:** Directly overlaps with Feature #1 (preventing credential exfiltration via prompt injection by keeping real keys out of the agent).
- **The Gap:** Tied to the Infisical ecosystem (proxy tokens, Infisical service setup, TLS cert management). Heavy if a solo dev just has a `.env` file on their laptop and wants zero-account protection.

### B. AgentSecrets (`The-17/agentsecrets`)
- **What it does:** MIT-licensed "zero-knowledge credential infrastructure" for AI agents. Includes a local HTTP proxy (`agentsecrets proxy start`), an MCP server (`@the-17/agentsecrets`), `agentsecrets env -- <cmd>`, domain allowlists (`api.stripe.com`), and proxy audit logs. Explicitly markets *"The AI agent never receives secret values in any response."*
- **Overlap with Agent Guard:** Very high on Feature #1. Already has PyPI/Go/npm distribution and a Hacker News launch behind it.
- **The Gap:** Positioned as a full team secrets platform (cloud sync, workspaces, SDKs) rather than a zero-dependency local dev guardrail that also gates destructive shell/MCP actions.

### C. Peta (Agent Vault & Gateway)
- **What it does:** Combines *both* of Agent Guard's core features: `Peta Core` (vault + short-lived tokens + on-the-fly secret injection), `Peta Console` (RBAC/policies), and `Peta Desk` (human-in-the-loop approval queue for high-risk actions like deleting records or payments).
- **Overlap with Agent Guard:** Conceptual twin at the team/enterprise tier.
- **The Gap:** Architecture is multi-tier (Core + Console + web Desk queue). Not a lightweight single-binary/stdlib terminal tool for a solo dev.

### D. Docker MCP Gateway & ToolHive (`stacklok/toolhive`)
- **What they do:** Run each MCP server in an isolated container, inject secrets from container secret stores or HashiCorp Vault (`thv run --secret ...`), and enforce signed images / Cedar policies.
- **The Gap:** Only govern **containerized MCP traffic**. When Claude Code or Cursor runs a local shell command (`rm -rf`, `psql $DATABASE_URL`, `curl -H "Authorization: Bearer $KEY"`), Docker MCP Gateway and ToolHive are completely out of the loop.

### E. Native Coding Agent Controls (Claude Code / Cursor / Antigravity)
- **What they do:** Built-in OS sandboxes (`bubblewrap` on Linux, `Seatbelt` on macOS), network allowlists, and interactive `[A]llow / [B]lock` permission prompts (plus Claude Code's `PreToolUse` hooks).
- **Why this matters:** **Feature #2 (risky-action pause button) is already built into the agents themselves.** Developers are already fatigued by native permission prompts.

---

## 3. Summary: What Is Covered vs. What Actually Makes Devs Switch

### What existing tools already cover:
1. **MCP-only secret injection & container isolation:** Docker MCP Gateway, ToolHive, Peta.
2. **HTTP credential proxying for agents:** Infisical Agent Vault, AgentSecrets.
3. **Basic `[A]llow / [B]lock` pausing on shell/tool calls:** Native Claude Code, Cursor, and Antigravity permissions.

### The real gap that makes devs actually switch:
Devs will **not** switch for another MCP gateway or another `[A]llow / [B]lock` prompt. They will switch for **one specific workflow pain** that none of the above solve cleanly in 30 seconds:

> **"Let my coding agent run tests, `curl` APIs, and use local MCP tools with real credentials—without ever letting the LLM see my `.env` or echo a key into chat/logs—with zero Docker, zero accounts, and zero config."**

Specifically, the wedge is **unified local `.env.real` fake-token virtualization across BOTH shell commands and stdio MCP servers**, paired with **smart exfiltration-focused pausing** (only pausing when a fake token is about to leave to an unknown URL, or a truly destructive action is attempted—*reducing* prompt fatigue rather than adding to it).
