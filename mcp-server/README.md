# AgentGate MCP server

The MCP stdio adapter exposes AgentGate's `run_command`, `write_file`, and `read_file`
agent tools. AgentGate remains responsible for authorization, policy decisions, human
approvals, execution, and audit logging.

## Setup

Requires Node.js 20+ and a running AgentGate backend. Install the adapter dependency
from the repository root:

```powershell
npm install --prefix mcp-server
```

Set `AGENTGATE_AGENT_TOKEN` in the MCP client's environment to the agent token created
by AgentGate. Do not use the admin token. `AGENTGATE_URL` optionally selects the backend
base URL and defaults to `http://127.0.0.1:8000`; the adapter accepts only HTTP loopback
hosts (`localhost`, `127.0.0.1`, or `::1`).

To launch from the repository root, run `npm run mcp`. MCP clients may instead launch
`node` with `mcp-server/index.js` as the argument and the same environment variables.
The adapter communicates over stdio; stdout is reserved for MCP protocol messages.

## Backend API contract

The adapter uses only the routes implemented in `backend/src/server.js`:

- `POST /api/agent/call`, with `Authorization: Bearer ${AGENTGATE_AGENT_TOKEN}` and a
  JSON body containing `tool`, `session_id`, and that tool's arguments.
- `GET /api/agent/requests/:rid`, with the same Authorization header, to poll a request
  after `/api/agent/call` returns `pending_approval`.

The call body is strict. `tool` is `run_command`, `write_file`, or `read_file`;
`session_id` is optional and must match `^[A-Za-z0-9_.-]{1,64}$` (default `default`);
`command` is limited to 4000 characters; `path` to 1024; `content` to 500000; and
`overwrite` defaults to false. MCP tool schemas enforce the fields required by each
operation, while the backend still performs authoritative validation.

The call endpoint returns `denied` with reasons and risk, `pending_approval` with
request ID/reasons/risk/expiry, or `executed` / `failed` with request ID/risk/result.
When pending, the adapter polls the request-status endpoint through transient `pending`
or `approved` until `executed`, `failed`, `denied`, or `expired`. It returns that status
payload to the MCP caller. The default poll interval is 1000 ms and the default maximum
wait is 300000 ms; override with `AGENTGATE_MCP_POLL_INTERVAL_MS` (100–10000) and
`AGENTGATE_MCP_MAX_WAIT_MS` (1000–3600000). A timeout does not cancel the underlying
AgentGate approval request.

## Security and verification

The MCP server receives only the agent token and cannot approve requests. Human
decisions still require the separate admin token in the AgentGate console. Configure
AgentGate as the agent's only shell/file pathway; otherwise another tool could bypass
the gate.

Run the adapter contract tests with `npm test --prefix mcp-server`; they use a fake
fetch implementation and do not start the backend or MongoDB.
