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

```
agentgate/
├── backend/        Express API, gate pipeline, scorer, executor, MongoDB ledger, tests
├── frontend/       React + Vite approval console
├── mcp-server/     MCP stdio wrapper for agents
├── workspace/      the ONLY folder the agent can read or write
├── SECURITY.md     threat model and honest limitations
└── package.json    root convenience scripts
```

---

## Setup and installation

**Prerequisites**
- [Node.js 20+](https://nodejs.org)
- [MongoDB Community Server](https://www.mongodb.com/try/download/community) (free), running locally on `127.0.0.1:27017`
  (Windows: `net start MongoDB`)

```bash
git clone https://github.com/<your-username>/agentgate.git
cd agentgate

npm run setup     # installs backend, frontend (and MCP server) dependencies
npm run init      # creates backend/.env and prints two tokens. SAVE BOTH.
```

`npm run init` prints an **ADMIN token** (for you and the console) and an **AGENT token** (the only credential
the agent receives). They are different on purpose. Never give the admin token to the agent.

Optional but recommended, make the ledger append-only at the database level:

```bash
mongosh --file backend/scripts/mongo-append-only.js
```

---

## Running the application

Use three terminals.

```bash
# 1) Backend  ->  http://127.0.0.1:8000
npm run backend

# 2) Console  ->  http://127.0.0.1:5173   (paste the ADMIN token)
npm run frontend

# 3) Demo agent: 15 benign and malicious actions
#    PowerShell:  $env:AGENTGATE_AGENT_TOKEN="<agent token>"
#    bash/zsh:    export AGENTGATE_AGENT_TOKEN="<agent token>"
npm run demo
```

Then open the console: safe actions already ran, attacks were denied, and the risky ones (IAM `s3:*`, disabled
TLS checks, unpinned installs) are waiting in **Approvals**.

**Connect a real agent through MCP**

```bash
AGENTGATE_AGENT_TOKEN=<agent token> npm run mcp
```

or register `npm --prefix /path/to/agentgate run mcp` as a stdio server in your MCP client, with the agent
token in its environment. Disable the agent's own shell and file tools so AgentGate is its only way to act.

**Run the tests**

```bash
npm test
```

**Troubleshooting**
- *"Internal Server Error" on the login screen* usually means the backend is not running. Check terminal 1:
  the backend refuses to start if MongoDB is unreachable, by design (nothing may run un-audited).
- *"That token was not accepted"*: the console needs the **ADMIN** token, not the agent token.
- On native Windows the console shows **Weak isolation**. Run the backend under WSL2 with
  `sudo apt install bubblewrap` for strong isolation.

---

## Screenshots

| Approval queue | Simulator (dry run, denied) | Audit ledger |
|---|---|---|
| ![Approvals](docs/screenshots/approvals.png) | ![Simulator](docs/screenshots/simulator-denied.png) | ![Audit](docs/screenshots/audit-ledger.png) |

<!-- Add a short screen recording or GIF here, e.g. docs/demo.gif -->

---

## AI development experience: building with CodeZero (Code0)

I built AgentGate with **CodeZero**, an AI coding agent. It isolated each initiative on its own `code0/...`
plan branch, produced a plan first, and waited for my approval before editing anything.

**Overall experience: very smooth.** CodeZero respected the security invariants I set (fail-closed behaviour,
no third-party browser requests, one branch per feature), kept the backend tests and Vite build green after
every change, and its Bug Hunter sub-agent caught subtle issues I had not spotted.

**The one real cost was waiting for approvals.** Every plan needed a human click before work could continue, so
the agent sat idle whenever I was away. That is the right default for safety, but it exposes limits of
plan-level approval that AgentGate was designed to address:

| Limitation I ran into | How AgentGate solves it |
|---|---|
| Approval is per *plan*, so one click blesses many future actions, and what finally runs may differ from what was reviewed | Approval is per **action**, bound to the payload SHA-256 and re-validated just before execution. |
| Everything waits for a human, safe or not (approval fatigue) | **Risk-tiered**: low-risk actions run instantly, only blast-radius scores at or above the threshold queue for review. |
| Reviewers see a plan in prose, not the real command or diff | The console shows the exact command or diff, the pipeline stage that stopped it, and risk bars. |
| No independent, tamper-evident record of what an agent actually did | Hash-chained MongoDB ledger with one-click verification. |
| Agents with shell access can obfuscate commands or reach secrets and `.git/hooks` | No shell is ever invoked, plus canonicalization, protected paths, egress allowlist and secret redaction. |
| No safe way to ask "would this be allowed?" without running it | The no-side-effect **Simulator** dry-runs all five stages. |

Other friction (not solvable by AgentGate): the repository was not indexed in CodeZero's cloud graph, so it fell
back to local file scans, and occasional task-control disconnects paused execution mid-plan.

### Specific tasks where I used CodeZero

| # | Task (branch) | What CodeZero delivered | Verification |
|---|---|---|---|
| 1 | **Security bug hunt** (`identify-and-fix-agentgate-bugs`) | Closed four gaps: blocked destructive `git push` variants with attached values, required approval for `npm`/`pnpm`/`yarn` lifecycle scripts, added pre-execution digest revalidation for reviewed executables and scripts, and capped approval history at 100 items with expiry audit flushes. | 60 tests passing |
| 2 | **MCP stdio wrapper** (`scaffold-agentgate-mcp-server`, `align-mcp-with-agent-api`) | Built `mcp-server/` exposing `run_command`, `write_file` and `read_file` with loopback-only URL validation, agent-token auth, strict `session_id` schema and bounded polling for `pending_approval`. | 6 MCP + 55 backend tests |
| 3 | **No-side-effect simulator** (`dry-run-stage-breakdown`) | Added `dry_run: true` to the gate and `/api/admin/simulate`, returning per-stage reasons and findings without executing or writing to MongoDB, surfaced in the console even on denials. | 57 tests + frontend build |
| 4 | **Fail-closed semantic risk scorer** (`semantic-risk-evaluator`) | Optional backend-only `semanticRisk.js` for gray-zone scores; sends redacted context, defaults to `REQUIRE_APPROVAL` on any timeout, HTTP error or malformed response. | 65 tests |
| 5 | **Diagnostics and console header** (`admin-diagnostics-header`) | Added `/api/admin/diagnostics`, which checks MongoDB `connectionStatus` for exact `insert`/`find` privileges, and rendered isolation mode, policy SHA-256 and ledger role status in the console. | 59 tests + frontend build |

Also: HTTP response-shape tests and simulated duplicate-sequence hash-chain recovery tests
(`validate-api-and-database`), with in-memory vs live MongoDB limits documented in this README and `SECURITY.md`.

---

## Security notes and limitations

AgentGate is defence in depth for a prototype, not a guarantee. See [`SECURITY.md`](SECURITY.md). Key points:
the gate only works if it is the agent's **only** way to act; native Windows/macOS has weak isolation; the
blast-radius scorer is rule-based and should be treated as a tripwire for human review; the approval queue is
in memory and is lost on restart; and a default local MongoDB is trusted unless you enable authorization and
the append-only user.

## License

MIT (add a `LICENSE` file before publishing).
