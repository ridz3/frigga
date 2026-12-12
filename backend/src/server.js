// AgentGate HTTP API (Express).
//   /api/agent/*  agent token  - propose actions (the agent can never approve its own)
//   /api/admin/*  admin token  - human console: approvals, simulator, audit, policy (read-only)
// Bound to 127.0.0.1 only. No telemetry, no outbound calls.
import crypto from "node:crypto";
import express from "express";
import { z } from "zod";
import * as config from "./config.js";
import * as gateModule from "./gate.js";
import * as executor from "./executor.js";
import { getPolicy, policySha } from "./policy.js";
import { ApprovalStore } from "./approvals.js";
import { redact } from "./secretsScan.js";
import { sha256 } from "./util.js";

export const VERSION = "0.1.0";
const httpError = (status, detail) => Object.assign(new Error(detail), { status, detail });
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res)).catch(next);

class RateLimiter {
  #hits = new Map();
  count(key, windowMs = 60_000) {
    const now = Date.now(), q = (this.#hits.get(key) ?? []).filter((t) => now - t < windowMs);
    this.#hits.set(key, q);
    return q.length;
  }
  hit(key) { this.#hits.set(key, [...(this.#hits.get(key) ?? []), Date.now()]); }
}

const safeEqual = (a, b) => crypto.timingSafeEqual(crypto.createHash("sha256").update(a).digest(), crypto.createHash("sha256").update(b).digest());

const Tool = z.enum(["run_command", "write_file", "read_file"]);
const body = {
  command: z.string().max(4000).nullish(), path: z.string().max(1024).nullish(),
  content: z.string().max(500_000).nullish(), overwrite: z.boolean().default(false),
};
const AgentCall = z.object({ session_id: z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/).default("default"), tool: Tool, ...body }).strict();
const Simulate = z.object({ tool: Tool, ...body, dry_run: z.boolean().default(false) }).strict();
const Decide = z.object({ action: z.enum(["approve", "deny"]), payload_sha256: z.string().regex(/^[0-9a-f]{64}$/), note: z.string().max(300).default("") }).strict();

function parse(schema, data) {
  const r = schema.safeParse(data ?? {});
  if (!r.success) throw httpError(422, "invalid request: " + r.error.issues.map((i) => `${i.path.join(".") || "body"} ${i.message}`).join("; "));
  return r.data;
}

export function createApp({ ledger, store = new ApprovalStore(), gate = gateModule }) {
  const app = express();
  const limiter = new RateLimiter();
  app.disable("x-powered-by");

  const log = (rid, session, tool, action, sha, risk, decision, reason, actor) =>
    ledger.append({ session_id: session, request_id: rid, tool, action, content_sha256: sha, risk, decision, reason, actor });

  // Host-header check (DNS-rebinding defense) + hardening headers.
  app.use((req, res, next) => {
    const hostHeader = (req.headers.host ?? "").toLowerCase();
    const host = hostHeader.startsWith("[") ? hostHeader.slice(0, hostHeader.indexOf("]") + 1) : hostHeader.split(":")[0];
    if (!config.ALLOWED_HOSTS.has(host)) return res.status(400).json({ detail: "invalid host header" });
    res.set({ "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", "Cross-Origin-Resource-Policy": "same-origin" });
    next();
  });
  app.use(express.json({ limit: "1mb" }));   // no CORS headers at all: the console uses the same-origin dev proxy

  const authenticate = (expected, role) => (req, _res, next) => {
    const ip = req.socket.remoteAddress ?? "unknown";
    if (limiter.count(`fail:${ip}`) >= 10) return next(httpError(429, "too many failed attempts; wait a minute"));
    const h = req.headers.authorization ?? "";
    const token = h.startsWith("Bearer ") ? h.slice(7) : "";
    if (!safeEqual(token, expected)) { limiter.hit(`fail:${ip}`); return next(httpError(401, "invalid credentials")); }
    limiter.hit(`rate:${role}`);
    if (limiter.count(`rate:${role}`) > config.RATE_LIMIT_PER_MINUTE) return next(httpError(429, "rate limit exceeded"));
    next();
  };
  const agentAuth = authenticate(config.AGENT_TOKEN, "agent");
  const adminAuth = authenticate(config.ADMIN_TOKEN, "admin");

  const flushExpired = async () => {
    for (const r of store.drainExpired()) {
      await log(r.id, r.session_id, r.tool, r.display.command || r.display.path || "", r.payload_sha256, r.risk,
        "EXPIRED", "no human decision before the deadline", "system");
    }
  };

  // Look up first, then flush: the lookup itself is what marks a request expired.
  const getRequest = async (id) => { const r = store.get(id); await flushExpired(); return r; };

  const runAndLog = async (rid, session, tool, d, actor) => {
    let status, result, label, detail;
    try {
      result = await gate.execute(d.plan);
      status = "executed"; label = "EXECUTED";
      detail = tool === "run_command" ? `exit_code=${result.exit_code} isolation=${result.isolation}` : "ok";
    } catch (e) {
      const known = e instanceof executor.ExecError;
      result = { error: known ? e.message : "internal execution error" };
      status = "failed"; label = "EXEC_FAILED"; detail = known ? e.message : (e?.name ?? "Error");
    }
    await log(rid, session, tool, d.action, d.payload_sha256, d.risk, label, detail, actor);
    return [status, result];
  };

  const decisionJson = (d) => ({ decision: d.decision, reasons: d.reasons, risk: d.risk, trace: d.trace,
    display: d.display, payload_sha256: d.payload_sha256, ...(d.dry_run ? { dry_run: true } : {}) });
  const toParams = (b) => ({ command: b.command ?? null, path: b.path ?? null, content: b.content ?? null, overwrite: b.overwrite });

  // ------------------------------------------------------------------ public
  app.get("/api/health", (_req, res) => res.json({ status: "ok" }));

  // ------------------------------------------------------------------ agent
  app.post("/api/agent/call", agentAuth, wrap(async (req, res) => {
    const call = parse(AgentCall, req.body);
    const params = toParams(call);
    const d = gate.evaluate(call.tool, params);
    const reason = d.reasons.join("; ") || "all stages passed";
    if (d.decision === "DENY") {
      const rid = crypto.randomUUID().replaceAll("-", "");
      await log(rid, call.session_id, call.tool, d.action, d.payload_sha256, d.risk, "DENY", reason, "policy");
      return res.json({ request_id: rid, status: "denied", reasons: d.reasons, risk: d.risk });
    }
    if (d.decision === "REQUIRE_APPROVAL") {
      let reqItem;
      try {
        reqItem = store.add({ session_id: call.session_id, tool: call.tool, params, payload_sha256: d.payload_sha256,
          display: d.display, risk: d.risk, reasons: d.reasons, trace: d.trace });
      } catch { throw httpError(503, "approval queue is full"); }
      await flushExpired();
      await log(reqItem.id, call.session_id, call.tool, d.action, d.payload_sha256, d.risk, "PENDING_APPROVAL", reason, "policy");
      return res.json({ request_id: reqItem.id, status: "pending_approval", reasons: d.reasons, risk: d.risk, expires_in: config.APPROVAL_TTL_SECONDS });
    }
    const rid = crypto.randomUUID().replaceAll("-", "");
    await log(rid, call.session_id, call.tool, d.action, d.payload_sha256, d.risk, "ALLOWED", reason, "policy");
    const [status, result] = await runAndLog(rid, call.session_id, call.tool, d, "policy");
    res.json({ request_id: rid, status, risk: d.risk, result });
  }));

  app.get("/api/agent/requests/:rid", agentAuth, wrap(async (req, res) => {
    const r = await getRequest(req.params.rid);
    if (!r) throw httpError(404, "unknown request");
    res.json({ request_id: r.id, status: r.status, reasons: r.reasons, result: r.result, note: r.note });
  }));

  // ------------------------------------------------------------------ admin
  app.get("/api/admin/status", adminAuth, wrap(async (_req, res) => {
    res.json({ version: VERSION, platform: process.platform, workspace: config.WORKSPACE_ROOT, threshold: config.RISK_THRESHOLD,
      approval_ttl: config.APPROVAL_TTL_SECONDS, isolation: executor.isolationInfo(),
      require_strong_isolation: config.REQUIRE_STRONG_ISOLATION, policy_sha256: policySha(),
      pending: store.list().pending.length, audit_head: await ledger.head() });
  }));

  app.get("/api/admin/diagnostics", adminAuth, wrap(async (_req, res) => {
    const isolation = executor.isolationInfo();
    const host = process.platform === "win32" ? "Windows" : process.platform === "darwin" ? "macOS" : process.platform;
    const isolationLabel = isolation.strength === "strong" ? "Strong: bubblewrap"
      : ["Windows", "macOS"].includes(host) ? `Weak: native ${host}` : `Weak: ${host} without bubblewrap`;
    res.json({
      isolation: {
        ...isolation,
        label: isolationLabel,
      },
      policy_sha256: policySha(),
      mongodb_append_only: await ledger.verifyAppendOnlyRole(config.MONGODB_DB, config.AUDIT_COLLECTION),
    });
  }));

  app.get("/api/admin/pending", adminAuth, wrap(async (_req, res) => {
    const { pending, done } = store.list();
    await flushExpired();
    res.json({ pending: pending.map((r) => ApprovalStore.publicView(r)), recent: done.map((r) => ApprovalStore.publicView(r, false)),
      server_time: Date.now() / 1000 });
  }));

  app.post("/api/admin/decide/:rid", adminAuth, wrap(async (req, res) => {
    const b = parse(Decide, req.body);
    const r = await getRequest(req.params.rid);
    if (!r) throw httpError(404, "unknown request");
    if (r.status === "expired") throw httpError(410, "request expired; the agent must submit it again");
    if (r.status !== "pending") throw httpError(409, `request is already ${r.status}`);
    if (!safeEqual(b.payload_sha256, r.payload_sha256)) throw httpError(409, "payload hash mismatch: refresh and review the current request");
    const note = redact(b.note).slice(0, 300);
    const action = r.display.command || r.display.path || "";
    if (b.action === "deny") {
      r.status = "denied"; r.decided_at = Date.now() / 1000; r.note = note;
      await log(r.id, r.session_id, r.tool, action, r.payload_sha256, r.risk, "DENIED_BY_HUMAN", note || "denied", "human");
      return res.json({ status: "denied" });
    }
    const d = gate.evaluate(r.tool, r.params);   // re-evaluate: the world may have changed since submission
    if (d.decision === "DENY" || d.payload_sha256 !== r.payload_sha256) {
      r.status = "denied"; r.decided_at = Date.now() / 1000; r.note = "voided: state changed since the request was submitted";
      await log(r.id, r.session_id, r.tool, action, r.payload_sha256, r.risk, "APPROVAL_VOID", r.note, "system");
      throw httpError(409, r.note);
    }
    r.decided_at = Date.now() / 1000; r.note = note; r.status = "approved";
    await log(r.id, r.session_id, r.tool, d.action, d.payload_sha256, d.risk, "APPROVED_BY_HUMAN", note || "approved", "human");
    const [status, result] = await runAndLog(r.id, r.session_id, r.tool, d, "human-approved");
    r.status = status; r.result = result;
    res.json({ status, result });
  }));

  app.post("/api/admin/simulate", adminAuth, wrap(async (req, res) => {
    const b = parse(Simulate, req.body);
    const d = gate.evaluate(b.tool, toParams(b), { dry_run: b.dry_run });
    if (!b.dry_run) {
      await log(crypto.randomUUID().replaceAll("-", ""), "simulator", b.tool, d.action, d.payload_sha256, d.risk,
        `SIM_${d.decision}`, d.reasons.join("; ") || "all stages passed", "human");
    }
    res.json(decisionJson(d));
  }));

  app.get("/api/admin/audit", adminAuth, wrap(async (req, res) => {
    const before = Number.parseInt(req.query.before_id, 10);
    res.json({ items: await ledger.list(req.query.limit, Number.isFinite(before) ? before : null), head: await ledger.head() });
  }));
  app.get("/api/admin/audit/verify", adminAuth, wrap(async (_req, res) => res.json(await ledger.verify())));

  // Read-only. There is deliberately no endpoint that modifies policy.
  app.get("/api/admin/policy", adminAuth, wrap(async (_req, res) => res.json({ sha256: policySha(), policy: getPolicy(), threshold: config.RISK_THRESHOLD })));

  // Never leak internals.
  app.use((_req, res) => res.status(404).json({ detail: "not found" }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    const status = err.status ?? err.statusCode ?? 500;
    if (status === 500) console.error("internal error:", err?.name, err?.message);
    const detail = status === 500 ? "internal error" : status === 413 ? "request too large"
      : err.type === "entity.parse.failed" ? "invalid JSON" : err.detail ?? err.message;
    res.status(status).json({ detail });
  });

  return { app, store, ledger };
}
