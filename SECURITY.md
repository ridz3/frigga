# Security model

## Trust boundaries

| Party | Holds | Can do |
|-------|-------|--------|
| Coding agent | `AGENT` token only | Propose `run_command`, `write_file`, `read_file`. Never approve. |
| Human reviewer | `ADMIN` token | Approve or deny, simulate, read audit and policy. |
| AgentGate | Policy, ledger, tokens (in `backend/`, hidden from the agent) | Decide, execute, record. |

The agent is assumed hostile or prompt-injected. The scorer is rule-based, so it has no prompt
to inject. Policy cannot be changed through the API, and any change to `default.json` at runtime
makes every action fail closed.

## Controls, mapped to attacks

| Attack | Control |
|--------|---------|
| Obfuscated shell (`base64 -d \| sh`, `$(...)`, backticks, `%VAR%`) | Own tokenizer; operators and substitution rejected; **no shell is ever invoked** (`shell=False`) |
| Path traversal, symlink/junction, UNC, `file:stream`, `CON`/`NUL` | `resolve_path` + symlink check + workspace containment, on every path and path-like argument |
| Reading secrets, `.env`, keys, `printenv` | Tier-0 protected classes (checked *before* existence, so files can't be probed); env tools hard-denied; outputs secret-redacted |
| Tampering with policy, ledger, hooks | Guard directory outside the workspace; `.git/hooks`/config blocked; policy hash re-checked every call |
| Stdin self-approval | Approvals use a separate credential and API the agent never receives; decisions bind to the payload SHA-256 |
| TOCTOU (file or script changes after review) | Approval re-evaluates the action; write requires unchanged base hash; scripts and arg paths re-verified at execution |
| Exfiltration | Egress allowlist on every URL; data-upload flags denied; no `ssh`/`nc`/`scp`; no network in bwrap unless the command needs it |
| Agent-authored code | Files written by the agent need approval before they are executed |
| Supply chain | Unpinned installs, VCS installs, `npx`, custom indexes, `--trusted-host` all flagged or denied |
| Audit tampering | SHA-256 hash chain (each row commits to the previous and its sequence number); `verify` reports the first broken row. Optional insert/find-only MongoDB user blocks edits at the database |
| Local web attacks | Loopback bind, Host-header check (DNS rebinding), tight CORS, brute-force throttle, rate limit, no-store headers, strict CSP on the production frontend |

## Privacy

No telemetry and no outbound calls by default. The optional semantic evaluator is disabled unless
`AGENTGATE_SEMANTIC_RISK_URL` is explicitly configured. When enabled, the backend sends redacted command
text or file diffs for gray-zone actions to that configured endpoint; use only a trusted local or operator-controlled
service. The frontend never calls that endpoint and receives no evaluator credentials. The audit ledger stores redacted action summaries and content
hashes, never file contents. Pending approvals (which hold file contents so they can be applied) live in memory only. Notes and command output are passed through secret redaction. MongoDB should run on this machine; the backend warns if `MONGODB_URI` points elsewhere. The
console keeps the admin token in memory only and loads no third-party fonts or scripts.

## Honest limitations (read before relying on this)

1. **There is no "zero-loophole" guarantee.** This is defence in depth for a prototype.
2. **The gate only works if it is the agent's only way to act.** If the agent also has its own
   shell or file tools, it can bypass AgentGate. Run the agent as a different OS user or container
   with no access to `backend/`, otherwise it could read `backend/.env`.
3. **Native Windows/macOS has weak isolation.** An approved process is only contained by a scrubbed
   environment, cwd, timeout and output cap. Use WSL2/Linux with bubblewrap for strong isolation.
4. **Egress filtering is command-level.** Under bubblewrap, network is all-or-nothing per command.
   Domain-level enforcement needs a proxy or firewall.
5. **The scorer is regex heuristics.** Creative code can evade it. Treat scores as a tripwire for
   human review, not proof of safety. The optional semantic evaluator is a second opinion only for
   otherwise-allowed actions scored 4–6; failures require approval and never make an action safer.
6. **Ledger anchoring.** A hash chain detects edits, not deletion of the newest rows or wholesale
   replacement. Copy the "ledger head" hash somewhere the agent cannot write.
7. **Prototype scope.** The approval queue is in memory (lost on restart), one admin, no TLS
   (loopback only), no MCP wrapper yet, and the `-r requirements.txt` check is shallow.
8. **MongoDB is trusted unless you harden it.** With a default local install anyone on the machine can
   edit the collection (the chain will show it, but cannot prevent it). Use `scripts/mongo-append-only.js`
   and enable MongoDB authorization.
9. **Tested on Linux with Node 22.** The Windows `.cmd` launcher path (npm shims via `cmd.exe`) and a real
   MongoDB server were not exercised in the build environment; run `npm test` and the demo on your machine.
