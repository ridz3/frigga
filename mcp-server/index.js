import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { pathToFileURL } from "node:url";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
const CALL_STATUSES = new Set(["executed", "failed", "denied", "pending_approval"]);
const REQUEST_STATUSES = new Set(["pending", "approved", "executed", "failed", "denied", "expired"]);
const TERMINAL_STATUSES = new Set(["executed", "failed", "denied", "expired"]);
const SESSION_ID_PATTERN = "^[A-Za-z0-9_.-]{1,64}$";

function configNumber(name, fallback, min, max) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function normalizeBaseUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error("AGENTGATE_URL must be a valid loopback URL"); }
  if (url.protocol !== "http:" || !LOOPBACK_HOSTS.has(url.hostname) || url.username || url.password) {
    throw new Error("AGENTGATE_URL must use HTTP on localhost, 127.0.0.1, or ::1 without URL credentials");
  }
  url.pathname = url.pathname.replace(/\/+$/, "");
  url.search = "";
  url.hash = "";
  return url.toString().replace(/\/$/, "");
}

const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isStringArray = (value) => Array.isArray(value) && value.every((item) => typeof item === "string");

function validateRisk(value) {
  if (!object(value) || !object(value.axes) || typeof value.max_score !== "number" || !Array.isArray(value.findings)) {
    throw new Error("AgentGate returned an invalid risk object");
  }
  return value;
}

function validateCallResponse(data) {
  if (!object(data) || typeof data.request_id !== "string" || !CALL_STATUSES.has(data.status)) {
    throw new Error("AgentGate returned an invalid call response");
  }
  if (data.status === "denied" || data.status === "pending_approval") {
    if (!isStringArray(data.reasons)) throw new Error("AgentGate returned invalid decision reasons");
    validateRisk(data.risk);
  } else {
    validateRisk(data.risk);
    if (!object(data.result)) throw new Error("AgentGate returned an invalid execution result");
  }
  if (data.status === "pending_approval" && typeof data.expires_in !== "number") {
    throw new Error("AgentGate returned an invalid approval expiry");
  }
  return data;
}

function validateRequestResponse(data) {
  if (!object(data) || typeof data.request_id !== "string" || !REQUEST_STATUSES.has(data.status) ||
      !isStringArray(data.reasons) || !(data.result === null || object(data.result)) || typeof data.note !== "string") {
    throw new Error("AgentGate returned an invalid request status response");
  }
  return data;
}

export const TOOL_DEFINITIONS = [
  {
    name: "run_command",
    description: "Propose a command to AgentGate. Risky commands wait for human approval.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", maxLength: 4000, description: "A single command; shell operators are not allowed." },
        session_id: { type: "string", maxLength: 64, pattern: SESSION_ID_PATTERN },
      },
      required: ["command"],
      additionalProperties: false,
    },
  },
  {
    name: "write_file",
    description: "Propose writing a file inside AgentGate's workspace.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", maxLength: 1024 },
        content: { type: "string", maxLength: 500000 },
        overwrite: { type: "boolean" },
        session_id: { type: "string", maxLength: 64, pattern: SESSION_ID_PATTERN },
      },
      required: ["path", "content"],
      additionalProperties: false,
    },
  },
  {
    name: "read_file",
    description: "Propose reading a file from AgentGate's workspace.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", maxLength: 1024 },
        session_id: { type: "string", maxLength: 64, pattern: SESSION_ID_PATTERN },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
];

export class AgentGateClient {
  constructor({
    baseUrl = process.env.AGENTGATE_URL || "http://127.0.0.1:8000",
    token = process.env.AGENTGATE_AGENT_TOKEN,
    fetchImpl = globalThis.fetch,
    pollIntervalMs = configNumber("AGENTGATE_MCP_POLL_INTERVAL_MS", 1000, 100, 10000),
    maxWaitMs = configNumber("AGENTGATE_MCP_MAX_WAIT_MS", 300000, 1000, 3600000),
    sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  } = {}) {
    if (!token || typeof token !== "string") throw new Error("AGENTGATE_AGENT_TOKEN is required");
    if (typeof fetchImpl !== "function") throw new Error("Fetch API is not available in this Node.js runtime");
    if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 1) throw new Error("pollIntervalMs must be a positive integer");
    if (!Number.isInteger(maxWaitMs) || maxWaitMs < 1) throw new Error("maxWaitMs must be a positive integer");
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.token = token;
    this.fetch = fetchImpl;
    this.pollIntervalMs = pollIntervalMs;
    this.maxWaitMs = maxWaitMs;
    this.sleep = sleep;
  }

  async #request(path, options = {}) {
    const response = await this.fetch(`${this.baseUrl}/api${path}`, {
      ...options,
      headers: {
        Authorization: `Bearer ${this.token}`,
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...options.headers,
      },
    });
    let data;
    try { data = await response.json(); }
    catch { throw new Error(`AgentGate returned invalid JSON (HTTP ${response.status})`); }
    if (!response.ok) {
      const detail = typeof data?.detail === "string" ? data.detail : `HTTP ${response.status}`;
      throw new Error(`AgentGate request failed (${response.status}): ${detail}`);
    }
    return data;
  }

  async callTool(name, input) {
    const sessionId = input.session_id ?? "default";
    const body = { tool: name, session_id: sessionId };
    if (name === "run_command") body.command = input.command;
    else {
      body.path = input.path;
      if (name === "write_file") {
        body.content = input.content;
        body.overwrite = input.overwrite ?? false;
      }
    }

    const result = validateCallResponse(await this.#request("/agent/call", {
      method: "POST",
      body: JSON.stringify(body),
    }));
    if (result.status !== "pending_approval") return result;
    return this.#poll(result.request_id);
  }

  async #poll(requestId) {
    const deadline = Date.now() + this.maxWaitMs;
    while (Date.now() < deadline) {
      await this.sleep(Math.min(this.pollIntervalMs, Math.max(0, deadline - Date.now())));
      if (Date.now() >= deadline) break;
      const result = validateRequestResponse(
        await this.#request(`/agent/requests/${encodeURIComponent(requestId)}`),
      );
      if (TERMINAL_STATUSES.has(result.status)) return result;
    }
    throw new Error(`Timed out waiting for human approval of request ${requestId}`);
  }
}

export function createServer(client) {
  const server = new Server(
    { name: "agentgate", version: "0.1.0" },
    { capabilities: { tools: {} } },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOL_DEFINITIONS }));
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    try {
      const { name, arguments: args = {} } = request.params;
      if (!TOOL_DEFINITIONS.some((tool) => tool.name === name)) throw new Error(`Unknown tool: ${name}`);
      const result = await client.callTool(name, args);
      return { content: [{ type: "text", text: JSON.stringify(result) }] };
    } catch (error) {
      return {
        isError: true,
        content: [{ type: "text", text: error instanceof Error ? error.message : "AgentGate request failed" }],
      };
    }
  });
  return server;
}

async function main() {
  const server = createServer(new AgentGateClient());
  await server.connect(new StdioServerTransport());
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : "MCP server failed to start");
    process.exitCode = 1;
  });
}
