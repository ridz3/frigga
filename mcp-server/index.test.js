import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AgentGateClient, TOOL_DEFINITIONS } from "./index.js";

const risk = { axes: {}, max_score: 0, findings: [] };
const response = (status, data) => ({
  ok: status >= 200 && status < 300,
  status,
  async json() { return data; },
});

describe("AgentGate MCP API contract", () => {
  it("defines only the three agent API tools with the backend session ID constraint", () => {
    assert.deepEqual(TOOL_DEFINITIONS.map((tool) => tool.name), ["run_command", "write_file", "read_file"]);
    for (const tool of TOOL_DEFINITIONS) {
      if (tool.inputSchema.properties.session_id) {
        assert.equal(tool.inputSchema.properties.session_id.pattern, "^[A-Za-z0-9_.-]{1,64}$");
      }
    }
  });

  it("calls only POST /api/agent/call with the configured AGENT bearer token", async () => {
    const requests = [];
    const client = new AgentGateClient({
      token: "agent-token",
      fetchImpl: async (url, options) => {
        requests.push({ url, options });
        return response(200, {
          request_id: "r1", status: "executed", risk,
          result: { bytes_written: 2, sha256: "digest" },
        });
      },
    });
    const result = await client.callTool("write_file", { path: "a.txt", content: "ok", session_id: "build_2" });
    assert.equal(result.status, "executed");
    assert.equal(requests.length, 1);
    assert.equal(requests[0].url, "http://127.0.0.1:8000/api/agent/call");
    assert.equal(requests[0].options.headers.Authorization, "Bearer agent-token");
    assert.deepEqual(JSON.parse(requests[0].options.body), {
      tool: "write_file", session_id: "build_2", path: "a.txt", content: "ok", overwrite: false,
    });
  });

  it("returns a valid denied response without polling", async () => {
    let requests = 0;
    const client = new AgentGateClient({
      token: "agent-token",
      fetchImpl: async () => {
        requests++;
        return response(200, { request_id: "r2", status: "denied", reasons: ["blocked"], risk });
      },
    });
    assert.equal((await client.callTool("read_file", { path: ".env" })).status, "denied");
    assert.equal(requests, 1);
  });

  it("polls GET /api/agent/requests/:rid through approved to a terminal state", async () => {
    const requests = [];
    const responses = [
      response(200, { request_id: "abc123", status: "pending_approval", reasons: ["review"], risk, expires_in: 300 }),
      response(200, { request_id: "abc123", status: "approved", reasons: ["review"], result: null, note: "ok" }),
      response(200, { request_id: "abc123", status: "executed", reasons: ["review"], result: { exit_code: 0 }, note: "ok" }),
    ];
    const client = new AgentGateClient({
      token: "agent-token", pollIntervalMs: 1, maxWaitMs: 1000, sleep: async () => {},
      fetchImpl: async (url, options) => { requests.push({ url, options }); return responses.shift(); },
    });
    const result = await client.callTool("run_command", { command: "node --version" });
    assert.equal(result.status, "executed");
    assert.deepEqual(requests.map((request) => request.url), [
      "http://127.0.0.1:8000/api/agent/call",
      "http://127.0.0.1:8000/api/agent/requests/abc123",
      "http://127.0.0.1:8000/api/agent/requests/abc123",
    ]);
    assert.ok(requests.every((request) => request.options.headers.Authorization === "Bearer agent-token"));
  });

  it("rejects malformed or undocumented API responses", async () => {
    const badCall = new AgentGateClient({
      token: "agent-token",
      fetchImpl: async () => response(200, { request_id: "r3", status: "unknown" }),
    });
    await assert.rejects(() => badCall.callTool("read_file", { path: "x" }), /invalid call response/);

    const badPoll = new AgentGateClient({
      token: "agent-token", pollIntervalMs: 1, maxWaitMs: 1000, sleep: async () => {},
      fetchImpl: async (url) => url.endsWith("/call")
        ? response(200, { request_id: "r4", status: "pending_approval", reasons: [], risk, expires_in: 300 })
        : response(200, { request_id: "r4", status: "approved", reasons: [], result: null }),
    });
    await assert.rejects(() => badPoll.callTool("read_file", { path: "x" }), /invalid request status response/);
  });

  it("surfaces API errors, bounds approval waiting, and restricts hosts to loopback", async () => {
    const failing = new AgentGateClient({
      token: "agent-token",
      fetchImpl: async () => response(401, { detail: "invalid credentials" }),
    });
    await assert.rejects(() => failing.callTool("read_file", { path: "x" }), /AgentGate request failed \(401\): invalid credentials/);

    const waiting = new AgentGateClient({
      token: "agent-token", pollIntervalMs: 1, maxWaitMs: 5,
      fetchImpl: async () => response(200, { request_id: "r5", status: "pending_approval", reasons: [], risk, expires_in: 300 }),
    });
    await assert.rejects(() => waiting.callTool("read_file", { path: "x" }), /Timed out waiting for human approval/);
    assert.throws(() => new AgentGateClient({ token: "agent-token", baseUrl: "https://example.com" }), /must use HTTP on localhost/);
  });
});
