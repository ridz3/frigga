// Out-of-band human approval queue (in memory: request contents are never written to the database).
// The agent holds only the agent token and can *create* requests. Only the admin token can decide,
// and the approver must echo the SHA-256 of the exact payload they reviewed.
import crypto from "node:crypto";
import * as config from "./config.js";

const MAX_TERMINAL_REQUESTS = 100;

export class ApprovalStore {
  #items = new Map();
  #expired = [];

  #prune() {
    const terminal = [...this.#items.values()]
      .filter((r) => r.status !== "pending")
      .sort((a, b) => (b.decided_at ?? b.created) - (a.decided_at ?? a.created));
    for (const r of terminal.slice(MAX_TERMINAL_REQUESTS)) this.#items.delete(r.id);
  }

  #expire() {
    const now = Date.now() / 1000;
    for (const r of this.#items.values()) {
      if (r.status === "pending" && r.expires < now) {
        r.status = "expired"; r.decided_at = now;
        this.#expired.push(r);
      }
    }
    this.#prune();
  }

  add({ session_id, tool, params, payload_sha256, display, risk, reasons, trace }) {
    this.#expire();
    const pending = [...this.#items.values()].filter((r) => r.status === "pending").length;
    if (pending >= config.MAX_PENDING) throw new Error("approval queue is full");
    const now = Date.now() / 1000;
    const req = {
      id: crypto.randomBytes(16).toString("hex"), session_id, tool, params, payload_sha256, display, risk, reasons, trace,
      created: now, expires: now + config.APPROVAL_TTL_SECONDS, status: "pending", decided_at: null, note: "", result: null,
    };
    this.#items.set(req.id, req);
    return req;
  }

  get(id) { this.#expire(); return this.#items.get(id); }

  list() {
    this.#expire();
    const all = [...this.#items.values()];
    return {
      pending: all.filter((r) => r.status === "pending").sort((a, b) => a.created - b.created),
      done: all.filter((r) => r.status !== "pending").sort((a, b) => (b.decided_at ?? b.created) - (a.decided_at ?? a.created)).slice(0, 25),
    };
  }

  drainExpired() { const out = this.#expired; this.#expired = []; this.#prune(); return out; }

  /** What the console sees. `params` (file contents) is deliberately never included. */
  static publicView(r, includeDisplay = true) {
    const { params, result, ...rest } = r;
    if (!includeDisplay) delete rest.display;
    return rest;
  }
}
