# AgentGate

**A pre-execution policy and blast-radius firewall for AI coding agents, built on the MERN stack.**

AI coding agents can run shell commands, edit files and install packages on your machine. AgentGate sits
between the agent and your workspace and treats the agent as an **untrusted process**. The agent can only
*propose* actions. AgentGate inspects every one through a five-stage pipeline, auto-allows the safe ones,
blocks the dangerous ones, and queues the risky ones for a human decision in a React console. Everything is
recorded in a tamper-evident, hash-chained audit ledger in MongoDB.

> Built for a hackathon-style challenge on agentic governance. The core idea: *approve the action that will
> actually run, not just the plan.*

![Approval queue](docs/screenshots/approvals.png)

---

## Features

**Safety pipeline (5 stages, fail-closed)**

| # | Stage | What it does |
|---|-------|--------------|
| 1 | Canonicalize | Resolves real paths (blocks `..`, symlinks, UNC paths, alternate data streams, device names). Tokenizes commands itself, so **no shell ever runs**; pipes, `&&`, `$(...)`, backticks and `%VAR%` are rejected. |
| 2 | Self-protection | Hard-blocks the firewall's own files, `.env`/keys, `.git/hooks` and git config. Not configurable. |
| 3 | Static policy | Binary allow / approve / deny lists, network egress allowlist, git and package-manager rules, secret scanning (patterns + entropy). |
| 4 | Blast radius | Scores 0-10 on four axes: infrastructure exposure, data destruction, secret leakage, supply chain. |
| 5 | Decision | `DENY`, `REQUIRE_APPROVAL` (score at or above the threshold, default 7) or `ALLOW`. Any internal error becomes a denial. |

**Human-in-the-loop approvals**
- Risk-tiered: low-risk actions run immediately; only risky ones wait for you.
- Approval is **bound to the payload SHA-256**, and the action is re-evaluated at approval time, so a file or
  script changed after review voids the approval (TOCTOU protection).
- The agent holds a different credential from the reviewer and can never approve its own request.

**Console (React)**
- Approval queue with the exact command or diff, pipeline trace, risk bars and findings.
- **Simulator**: dry-run any action through all five stages with no side effects, no execution, and no
  ledger writes, with per-stage reasons even when the action is denied.
- Audit ledger viewer with one-click chain verification, read-only policy viewer.
- Diagnostics header showing isolation mode, policy SHA-256 and whether the ledger user is append-only.

**Audit and privacy**
- SHA-256 hash-chained ledger in **local MongoDB**; optional insert/find-only database user so history cannot be rewritten.
- Only redacted summaries and content hashes are stored, never file contents or secrets. No telemetry, no third-party requests.

**Integrations**
- **MCP stdio server** (`mcp-server/`) exposing `run_command`, `write_file` and `read_file`, so MCP-capable
  agents call AgentGate natively. Loopback-only, token-authenticated, bounded polling for pending approvals.
- Optional **fail-closed semantic risk scorer** for gray-zone scores (4-6): redacted context is sent to a model
  endpoint you control (`AGENTGATE_SEMANTIC_RISK_URL`); any timeout, HTTP error or malformed reply defaults to
  `REQUIRE_APPROVAL`.

**Sandboxing**
- Commands run with `shell: false`, a scrubbed environment, workspace-only working directory, timeout and output cap.
- Strong isolation via **bubblewrap** on Linux/WSL2; clearly labelled *weak* on native Windows/macOS.

---

## Technologies used

| Layer | Technology |
|-------|-----------|
| Database | **MongoDB** (local) with the official Node driver |
| Backend | **Node.js 20+**, **Express 4**, Zod (request validation), `diff` (change analysis) |
| Frontend | **React 18**, **Vite 5**, plain CSS (system fonts only) |
| Agent integration | Model Context Protocol (stdio) |
| Sandbox | bubblewrap (Linux/WSL2), restricted subprocess fallback |
| Testing | Node's built-in test runner (`node:test`) |
| AI-assisted development | **CodeZero (Code0)** |

---

## Architecture

```mermaid
flowchart LR
    Agent["Coding agent<br/>(untrusted)"] -- "MCP stdio" --> MCP["mcp-server"]
    Agent -- "HTTP + AGENT token" --> API
    MCP -- "HTTP + AGENT token" --> API

    subgraph Backend["Express backend (127.0.0.1 only)"]
        API["/api/agent/*"] --> Gate["Gate pipeline<br/>1 Canonicalize<br/>2 Self-protection<br/>3 Static policy<br/>4 Blast radius<br/>5 Decision"]
        Gate -- "ALLOW" --> Exec["Sandboxed executor<br/>(bwrap / restricted subprocess)"]
        Gate -- "REQUIRE_APPROVAL" --> Queue["Approval queue<br/>(in memory)"]
        Gate -- "DENY" --> Ledger
        Exec --> Ledger[("MongoDB<br/>hash-chained audit ledger")]
        Queue --> Ledger
        Admin["/api/admin/*"] --> Queue
        Admin --> Ledger
    end

    Human["Human reviewer"] --> Console["React console<br/>(Vite, :5173)"]
    Console -- "ADMIN token" --> Admin
    Queue -- "approved + revalidated" --> Exec
```

**Trust boundaries**

| Party | Holds | Can do |
|-------|-------|--------|
| Coding agent | `AGENT` token | Propose `run_command`, `write_file`, `read_file`. Never approve. |
| Human reviewer | `ADMIN` token | Approve or deny, simulate, read audit and policy. |
| AgentGate | Policy, ledger, tokens (in `backend/`, hidden from the agent) | Decide, execute, record. |


