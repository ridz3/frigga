// Entry point: connect to LOCAL MongoDB, then serve the API on loopback only.
import { MongoClient } from "mongodb";
import * as config from "./config.js";
import * as executor from "./executor.js";
import { policySha } from "./policy.js";
import { AuditLedger } from "./audit.js";
import { createApp, VERSION } from "./server.js";

const LOCAL = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
let uriHost = "";
try { uriHost = new URL(config.MONGODB_URI).hostname; } catch { /* mongodb+srv and odd forms */ }
if (!LOCAL.has(uriHost)) {
  console.warn("\n  WARNING: MONGODB_URI is not a local address. Audit data would leave this machine.\n");
}

const client = new MongoClient(config.MONGODB_URI, { serverSelectionTimeoutMS: 4000, appName: "agentgate" });
try {
  await client.connect();
} catch {
  // Fail closed: with no audit trail, nothing may run.
  console.error(`\n  Cannot reach MongoDB at ${config.MONGODB_URI}.\n  Start it (Windows: "net start MongoDB", or run mongod) and try again.\n  AgentGate refuses to run without its audit ledger.\n`);
  process.exit(1);
}

const ledger = new AuditLedger(client.db(config.MONGODB_DB).collection(config.AUDIT_COLLECTION));
await ledger.init();
await ledger.append({ session_id: "-", request_id: "-", tool: "system", action: "server start", content_sha256: "-", risk: {},
  decision: "SERVER_START", reason: `policy sha256 ${policySha().slice(0, 16)}`, actor: "system" });

const { app } = createApp({ ledger });
const server = app.listen(config.PORT, "127.0.0.1", () => {
  const info = executor.isolationInfo();
  const bar = "=".repeat(68);
  console.log(`${bar}\n AgentGate ${VERSION}  |  http://127.0.0.1:${config.PORT}  |  workspace: ${config.WORKSPACE_ROOT}`);
  console.log(` MongoDB: ${config.MONGODB_URI} / ${config.MONGODB_DB}`);
  console.log(` Sandbox: ${info.backend} (${info.strength})`);
  if (config.ADMIN_TOKEN_GENERATED || config.AGENT_TOKEN_GENERATED) {
    console.log(" No tokens configured, so temporary ones were generated for this run.\n Run `npm run init` once to create persistent tokens.");
    if (config.ADMIN_TOKEN_GENERATED) console.log(` ADMIN token (paste into the dashboard): ${config.ADMIN_TOKEN}`);
    if (config.AGENT_TOKEN_GENERATED) console.log(` AGENT token (give ONLY to the agent):   ${config.AGENT_TOKEN}`);
  }
  console.log(bar);
});

const shutdown = () => { server.close(); client.close().finally(() => process.exit(0)); };
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
