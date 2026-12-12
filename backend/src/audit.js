// Tamper-evident audit ledger on MongoDB (SHA-256 hash chain).
//
// Privacy: only redacted action summaries and content hashes are stored, never file
// contents or secrets. The app only ever calls insert/find. For database-level append-only
// enforcement, run scripts/mongo-append-only.js to create a user that CANNOT update or delete.
// Any edit that bypasses this still breaks the chain and is reported by verify().
import { canon, sha256 } from "./util.js";

export const GENESIS = "0".repeat(64);
const HASHED = ["seq", "ts", "session_id", "request_id", "tool", "action", "content_sha256", "risk_json", "decision", "reason", "actor"];

export function verifyAppendOnlyPrivileges(status, database, collection) {
  const auth = status?.authInfo;
  const roleAssigned = auth?.authenticatedUserRoles?.some((role) =>
    role.role === "auditAppendOnly" && role.db === database);
  if (!roleAssigned || !Array.isArray(auth.authenticatedUserPrivileges)) {
    return { verified: false, status: "unverified" };
  }
  const privileges = auth.authenticatedUserPrivileges;
  const expectedActions = ["find", "insert"];
  const exact = privileges.length === 1 &&
    privileges[0].resource?.db === database &&
    privileges[0].resource?.collection === collection &&
    Array.isArray(privileges[0].actions) &&
    [...privileges[0].actions].sort().join(",") === expectedActions.join(",");
  return { verified: exact, status: exact ? "verified" : "unverified" };
}

const hashRow = (prev, payload) => sha256(prev + canon(payload));
const publicRow = (d) => {
  const { _id, risk_json, seq, ...rest } = d;
  return { id: seq, ...rest, risk: JSON.parse(risk_json) };
};

export class AuditLedger {
  /** @param collection a MongoDB collection (or anything with insertOne/findOne/find) */
  constructor(collection) {
    this.col = collection;
    this.queue = Promise.resolve();   // serialize appends within this process
  }

  async init() {
    try { await this.col.createIndex({ seq: 1 }, { unique: true }); }
    catch { /* a least-privilege user cannot create indexes; the admin script already did */ }
  }

  append(f) {
    const run = () => this.#append(f);
    const p = this.queue.then(run, run);
    this.queue = p.catch(() => {});
    return p;
  }

  async #append(f) {
    const base = {
      ts: new Date().toISOString(), session_id: f.session_id, request_id: f.request_id, tool: f.tool,
      action: String(f.action).slice(0, 1000), content_sha256: f.content_sha256,
      risk_json: canon(f.risk ?? {}), decision: f.decision, reason: String(f.reason).slice(0, 1000), actor: f.actor,
    };
    for (let attempt = 0; attempt < 8; attempt++) {
      const last = await this.col.findOne({}, { sort: { seq: -1 } });
      const prev = last?.row_hash ?? GENESIS;
      const seq = (last?.seq ?? 0) + 1;
      const payload = { seq, ...base };
      const row_hash = hashRow(prev, payload);
      try {
        await this.col.insertOne({ ...payload, prev_hash: prev, row_hash });
        return { id: seq, row_hash };
      } catch (e) {
        if (e?.code === 11000) continue;   // another writer took this seq; retry on the new head
        throw e;
      }
    }
    throw new Error("could not append to audit ledger");
  }

  async list(limit = 50, beforeId = null) {
    const n = Math.max(1, Math.min(Number(limit) || 50, 200));
    const filter = beforeId ? { seq: { $lt: Number(beforeId) } } : {};
    const docs = await this.col.find(filter).sort({ seq: -1 }).limit(n).toArray();
    return docs.map(publicRow);
  }

  async head() {
    const last = await this.col.findOne({}, { sort: { seq: -1 } });
    return last ? { id: last.seq, row_hash: last.row_hash } : { id: 0, row_hash: GENESIS };
  }

  async verify() {
    let prev = GENESIS, checked = 0;
    for await (const d of this.col.find({}).sort({ seq: 1 })) {
      const payload = Object.fromEntries(HASHED.map((k) => [k, d[k]]));
      if (d.seq !== checked + 1 || d.prev_hash !== prev || d.row_hash !== hashRow(prev, payload)) {
        return { ok: false, checked, broken_at_id: d.seq, head: (await this.head()).row_hash };
      }
      prev = d.row_hash;
      checked++;
    }
    return { ok: true, checked, broken_at_id: null, head: prev };
  }

  async verifyAppendOnlyRole(database, collection) {
    try {
      if (!this.col.db || this.col.db.databaseName !== database || typeof this.col.db.command !== "function") {
        return { verified: false, status: "unavailable" };
      }
      const status = await this.col.db.command({ connectionStatus: 1, showPrivileges: true });
      return verifyAppendOnlyPrivileges(status, database, collection);
    } catch {
      return { verified: false, status: "unavailable" };
    }
  }
}
