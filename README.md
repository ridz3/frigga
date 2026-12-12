# AgentGate (MERN)

A pre-execution policy and blast-radius firewall for coding agents. The agent is treated as an
**untrusted process**: it can only *propose* actions to AgentGate, which checks each one through
five stages, asks a human when the risk is high, runs approved actions in a sandbox, and records
everything in a tamper-evident ledger.

| Letter | Piece | Role here |
|--------|-------|-----------|
| **M** | MongoDB (local) | Hash-chained audit ledger |
| **E** | Express | The firewall API (`/api/agent/*`, `/api/admin/*`) |
| **R** | React + Vite | Approval console: queue, simulator, audit, policy |
| **N** | Node.js 20+ | Gate pipeline, scorer, sandboxed executor |

```
agentgate/
├── backend/               Express + MongoDB (the firewall)
│   ├── src/               config, canonicalizer, gate, scorer, secretsScan, audit, approvals, executor, server, index
│   ├── policies/          default.json (deterministic policy, hash-checked on every call)
│   ├── scripts/           initEnv.js, demoAgent.js, mongo-append-only.js
│   ├── test/              56 tests: escapes, obfuscation, secrets, approvals, TOCTOU, audit tamper
│   └── package.json       <- backend "requirements"
├── frontend/              React + Vite console (no third-party requests)
│   └── package.json       <- frontend "requirements"
├── workspace/             the ONLY folder the agent can read or write
├── package.json           convenience scripts for the whole project
└── SECURITY.md            threat model, guarantees, and honest limitations
```

## Prerequisites

- **Node.js 20 or newer** (https://nodejs.org)
- **MongoDB Community Server** (free, runs locally): https://www.mongodb.com/try/download/community
  On Windows the installer sets it up as a service listening on `127.0.0.1:27017`; make sure it is running
  (`net start MongoDB`). The backend refuses to start without it, because nothing may run un-audited.

## Quick start (Windows PowerShell)

```powershell
npm run setup                 # installs backend + frontend dependencies
npm run init                  # prints an ADMIN token and an AGENT token. Save both.

npm run backend               # terminal 1: http://127.0.0.1:8000
npm run frontend              # terminal 2: http://127.0.0.1:5173  -> paste the ADMIN token

$env:AGENTGATE_AGENT_TOKEN="<agent token>"
npm run demo                  # terminal 3: 15 attacks and edits; risky ones appear in the console
```

macOS/Linux is identical; use `export AGENTGATE_AGENT_TOKEN=...`. Run tests with `npm test`
(they need no MongoDB; they use an in-memory stand-in for the collection).

## Pointing a real agent at it

Your agent calls `POST http://127.0.0.1:8000/api/agent/call` with `Authorization: Bearer <AGENT token>`:

```json
{"tool": "run_command", "command": "npm test", "session_id": "task-42"}
{"tool": "write_file",  "path": "src/app.js", "content": "...", "overwrite": true}
{"tool": "read_file",   "path": "src/app.js"}
```

Responses: `executed`, `denied` (with reasons), or `pending_approval` (poll
`GET /api/agent/requests/{request_id}` until a human decides). The agent must have **no other** shell or
file tools, otherwise it can bypass the gate. Wrapping this API as an MCP server is the natural next step.

## The five stages

| # | Stage | What it does |
|---|-------|--------------|
| 1 | Canonicalize | Resolves real paths (rejects `..`, symlinks, UNC, ADS, device names). Tokenizes commands itself, so **no shell ever runs**: pipes, `&&`, `$(...)`, backticks and `%VAR%` are rejected. |
| 2 | Self-protection | Hard-blocks the firewall's own files, `.env`/keys, `.git/hooks`, git config. Not configurable. |
| 3 | Static policy | Binary allow/approve/deny lists, egress allowlist, git and package-manager rules, secret scanning (patterns + entropy). |
| 4 | Blast radius | Rule-based scores 0-10 on infrastructure exposure, data destruction, secret leakage, supply chain. |
| 5 | Decision | `DENY`, `REQUIRE_APPROVAL` (any score at or above the threshold, default 7) or `ALLOW`. Any internal error fails closed. |

Approved or allowed actions run with `shell: false`, a scrubbed environment, workspace-only cwd, timeout and
output cap, inside bubblewrap when available. Every decision is appended to a SHA-256 hash-chained MongoDB collection.

When `AGENTGATE_SEMANTIC_RISK_URL` is configured, the backend sends only redacted command text or a redacted
file diff to that endpoint for otherwise-allowed command and write actions scored 4–6. The endpoint must accept
JSON and return exactly `{"decision":"ALLOW"}` or `{"decision":"REQUIRE_APPROVAL"}`. Any timeout, network or
HTTP error, invalid response, or explicit approval result requires human approval. The evaluator is never called
by the frontend; configure only a trusted endpoint because the backend sends it action context.

## Make the ledger append-only at the database level (recommended)

MongoDB has no triggers, so the app only ever inserts and reads, and the hash chain detects edits. To make
rewriting impossible even if the backend is compromised, create an insert/find-only user:

```powershell
mongosh --file backend/scripts/mongo-append-only.js
```

then follow the comments in that file to enable authorization and update `MONGODB_URI`.

## Configuration (`backend/.env` or environment)

| Variable | Default | Meaning |
|----------|---------|---------|
| `AGENTGATE_ADMIN_TOKEN` / `AGENTGATE_AGENT_TOKEN` | generated | Two separate credentials (min 24 chars) |
| `MONGODB_URI` / `MONGODB_DB` | `mongodb://127.0.0.1:27017` / `agentgate` | A warning prints if the host is not local |
| `AGENTGATE_WORKSPACE` | `../workspace` | Agent sandbox directory (must not overlap `backend/`) |
| `AGENTGATE_RISK_THRESHOLD` | 7 | Score that triggers human approval |
| `AGENTGATE_SEMANTIC_RISK_URL` | unset | Optional backend-only semantic evaluator endpoint; unset keeps deterministic scoring only |
| `AGENTGATE_SEMANTIC_RISK_TIMEOUT_MS` | 1500 | Evaluator request timeout, bounded to 100–10000 ms |
| `AGENTGATE_APPROVAL_TTL` | 300 | Seconds before an unanswered request expires |
| `AGENTGATE_REQUIRE_STRONG_ISOLATION` | false | Refuse to run commands unless a kernel sandbox exists |

## Windows notes

On native Windows there is no kernel sandbox, so the console shows **Weak isolation**. The gate's checks still
apply in full; what's missing is OS-level containment of an *approved* process. For strong isolation run the
backend inside **WSL2** (`sudo apt install bubblewrap`) and set `AGENTGATE_REQUIRE_STRONG_ISOLATION=true`.
Windows shell built-ins (`dir`, `del`, `type`) are not executables, so they are unavailable by design; use
`node`, `git`, `npm`, `findstr`, `where`, etc.
