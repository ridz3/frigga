// Test harness: isolated temp workspace, fixed tokens, in-memory stand-in for a Mongo collection.
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agentgate-test-"));
fs.mkdirSync(path.join(tmp, "ws"));
process.env.AGENTGATE_WORKSPACE = path.join(tmp, "ws");
process.env.AGENTGATE_AGENT_TOKEN = "a".repeat(40);
process.env.AGENTGATE_ADMIN_TOKEN = "b".repeat(40);

export const config = await import("../src/config.js");
const { AuditLedger } = await import("../src/audit.js");
const { createApp } = await import("../src/server.js");

/** Implements just the subset of the MongoDB collection API that AuditLedger uses. */
export class FakeCollection {
  docs = [];
  async createIndex() {}
  async insertOne(doc) {
    if (this.docs.some((d) => d.seq === doc.seq)) throw Object.assign(new Error("E11000 duplicate key"), { code: 11000 });
    this.docs.push(structuredClone(doc));
  }
  #q(filter, sort) {
    let r = this.docs.filter((d) => filter?.seq?.$lt === undefined || d.seq < filter.seq.$lt);
    if (sort) { const [[k, dir]] = Object.entries(sort); r = [...r].sort((a, b) => (a[k] - b[k]) * dir); }
    return r;
  }
  async findOne(filter = {}, opts = {}) { const r = this.#q(filter, opts.sort)[0]; return r ? structuredClone(r) : null; }
  find(filter = {}) {
    const self = this; let sort, limit;
    const cur = {
      sort(s) { sort = s; return cur; }, limit(n) { limit = n; return cur; },
      async toArray() { let r = self.#q(filter, sort); if (limit) r = r.slice(0, limit); return r.map((d) => structuredClone(d)); },
      async *[Symbol.asyncIterator]() { for (const d of await cur.toArray()) yield d; },
    };
    return cur;
  }
}

export const collection = new FakeCollection();
collection.db = { databaseName: config.MONGODB_DB, command: async () => { throw new Error("MongoDB metadata unavailable in test harness"); } };
export const ledger = new AuditLedger(collection);
const { app, store } = createApp({ ledger });
export { store };

export const server = await new Promise((resolve) => { const s = app.listen(0, "127.0.0.1", () => resolve(s)); });
const base = `http://127.0.0.1:${server.address().port}`;
export const AGENT = { Authorization: "Bearer " + "a".repeat(40) };
export const ADMIN = { Authorization: "Bearer " + "b".repeat(40) };

export async function http_(method, url, headers = {}, body) {
  const res = await fetch(base + url, { method, headers: { "Content-Type": "application/json", ...headers }, body: body ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: res.status, json };
}
export const call = async (tool, extra = {}) => (await http_("POST", "/api/agent/call", AGENT, { tool, ...extra })).json;
export const admin = (method, url, body) => http_(method, url, ADMIN, body);
export const rawHostRequest = (host) => new Promise((resolve, reject) => {
  const req = http.request({ host: "127.0.0.1", port: server.address().port, path: "/api/health", headers: { host } }, (res) => { res.resume(); resolve(res.statusCode); });
  req.on("error", reject); req.end();
});
export const closeServer = () => server.close();
