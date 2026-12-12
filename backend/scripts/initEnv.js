// Create backend/.env with two strong, distinct random tokens (run once: npm run init).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const env = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", ".env");
if (fs.existsSync(env) && !process.argv.includes("--force")) {
  console.log(`${env} already exists. Use --force to regenerate (this invalidates old tokens).`);
  process.exit(0);
}
const admin = crypto.randomBytes(32).toString("base64url");
const agent = crypto.randomBytes(32).toString("base64url");
fs.writeFileSync(env,
  `AGENTGATE_ADMIN_TOKEN=${admin}\nAGENTGATE_AGENT_TOKEN=${agent}\n# Local MongoDB only. Keep this on 127.0.0.1 so audit data never leaves your machine.\nMONGODB_URI=mongodb://127.0.0.1:27017\nMONGODB_DB=agentgate\n`,
  { mode: 0o600 });

console.log(`Created ${env}\n`);
console.log("ADMIN token (paste into the dashboard; keep away from the agent):\n  ", admin, "\n");
console.log("AGENT token (the only credential the coding agent should receive):\n  ", agent, "\n");
console.log("To run the demo agent in this shell:");
console.log(`   PowerShell:  $env:AGENTGATE_AGENT_TOKEN="${agent}"`);
console.log(`   bash/zsh:    export AGENTGATE_AGENT_TOKEN="${agent}"`);
