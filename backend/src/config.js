// Central configuration. Security-relevant values are read once at startup.
// Secrets come from the environment or backend/.env, which lives inside the guarded
// backend directory that the agent is never allowed to touch.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const BASE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function loadDotenv(file) {
  if (!fs.existsSync(file)) return;
  for (const raw of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || !line.includes("=")) continue;
    const i = line.indexOf("=");
    const key = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim().replace(/^["']|["']$/g, "");
    if (!(key in process.env)) process.env[key] = value;
  }
}
loadDotenv(path.join(BASE_DIR, ".env"));

const int = (name, def, lo, hi) => {
  const n = Number.parseInt(process.env[name] ?? "", 10);
  return Math.max(lo, Math.min(hi, Number.isFinite(n) ? n : def));
};
const bool = (name) => ["1", "true", "yes", "on"].includes(String(process.env[name] ?? "").trim().toLowerCase());

const wsRaw = path.resolve(process.env.AGENTGATE_WORKSPACE || path.join(BASE_DIR, "..", "workspace"));
fs.mkdirSync(wsRaw, { recursive: true });
export const WORKSPACE_ROOT = fs.realpathSync.native(wsRaw);
export const POLICY_FILE = path.join(BASE_DIR, "policies", "default.json");

const norm = (p) => (process.platform === "win32" ? p.toLowerCase() : p);
const overlaps = (a, b) => {
  const x = norm(a).replace(/[\\/]+$/, ""), y = norm(b).replace(/[\\/]+$/, "");
  return x === y || x.startsWith(y + path.sep) || y.startsWith(x + path.sep);
};
if (overlaps(WORKSPACE_ROOT, BASE_DIR)) {
  throw new Error(`Workspace ${WORKSPACE_ROOT} overlaps the guarded backend directory. Keep them separate.`);
}

export const MONGODB_URI = process.env.MONGODB_URI || "mongodb://127.0.0.1:27017";
export const MONGODB_DB = process.env.MONGODB_DB || "agentgate";
export const AUDIT_COLLECTION = "audit";

export const RISK_THRESHOLD = int("AGENTGATE_RISK_THRESHOLD", 7, 1, 10);
export const SEMANTIC_RISK_URL = (process.env.AGENTGATE_SEMANTIC_RISK_URL ?? "").trim();
export const SEMANTIC_RISK_TIMEOUT_MS = int("AGENTGATE_SEMANTIC_RISK_TIMEOUT_MS", 1500, 100, 10_000);
export const APPROVAL_TTL_SECONDS = int("AGENTGATE_APPROVAL_TTL", 300, 30, 3600);
export const COMMAND_TIMEOUT_SECONDS = int("AGENTGATE_COMMAND_TIMEOUT", 30, 1, 300);
export const RATE_LIMIT_PER_MINUTE = int("AGENTGATE_RATE_LIMIT", 120, 10, 1000);
export const PORT = int("AGENTGATE_PORT", 8000, 1024, 65535);
export const MAX_OUTPUT_BYTES = 20_000;
export const MAX_PENDING = 100;
export const REQUIRE_STRONG_ISOLATION = bool("AGENTGATE_REQUIRE_STRONG_ISOLATION");
export const ALLOWED_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

function token(name) {
  const v = process.env[name] ?? "";
  return v.length >= 24 ? [v, false] : [crypto.randomBytes(32).toString("base64url"), true];
}
// Two separate credentials: the agent can only *propose*; only a human can *decide*.
export const [AGENT_TOKEN, AGENT_TOKEN_GENERATED] = token("AGENTGATE_AGENT_TOKEN");
export const [ADMIN_TOKEN, ADMIN_TOKEN_GENERATED] = token("AGENTGATE_ADMIN_TOKEN");
if (AGENT_TOKEN === ADMIN_TOKEN) throw new Error("Agent and admin tokens must differ.");
