// The firewall pipeline. Every tool call passes through five stages before anything runs:
//   1 Canonicalize     resolve paths, tokenize commands (no shell), detect obfuscation
//   2 Self-protection  Tier-0 hard block on guard files, secrets, git hooks
//   3 Static policy    deterministic rules, egress allowlist, secret scanning
//   4 Blast radius     rule-based scoring on four axes (0-10)
//   5 Decision         DENY, REQUIRE_APPROVAL or ALLOW
// Fail closed: any unexpected exception becomes DENY.
import fs from "node:fs";
import * as config from "./config.js";
import * as executor from "./executor.js";
import { ExecError } from "./executor.js";
import { getPolicy, PolicyTampered } from "./policy.js";
import * as scorer from "./scorer.js";
import { applySemanticRisk } from "./semanticRisk.js";
import * as secrets from "./secretsScan.js";
import { ParseError, PathError, isWithin, looksLikePath, norm, parseCommand, pathClass, rel, resolvePath } from "./canonicalizer.js";
import { canon, sha256 } from "./util.js";

const [S1, S2, S3, S4, S5] = ["Canonicalize", "Self-protection", "Static policy", "Blast radius", "Decision"];
const TIER0 = new Set(["self", "secret", "git_hooks", "git_config"]);
export const WRITTEN_FILES = new Set();   // files the agent authored this run (executing them needs approval)
const BAD_ARG = /[^A-Za-z0-9_@./\\:=+,~-]/;
const NPM_FORBIDDEN = new Set(["publish", "unpublish", "login", "adduser", "token", "owner", "access", "deprecate", "logout"]);
const GIT_SENSITIVE = ["hookspath", "sshcommand", "credential", "alias.", "fsmonitor", "core.editor", "core.pager", "gpg.program", "diff.external", "core.askpass"];
const INLINE_FLAGS = new Set(["-c", "-e", "--eval", "-p", "--print"]);
const emptyRisk = () => ({ axes: Object.fromEntries(scorer.AXES.map((a) => [a, 0])), max_score: 0, findings: [] });

class Ev {
  trace = []; denies = []; approvals = []; risk = emptyRisk();
  deny(stage, reason) { this.denies.push(reason); this.trace.push({ stage, outcome: "deny", detail: reason }); }
  needApproval(stage, reason) { this.approvals.push(reason); this.trace.push({ stage, outcome: "approval", detail: reason }); }
  stage(name, fn) {
    if (this.denies.length) {
      this.trace.push({ stage: name, outcome: "skipped", detail: `Not evaluated because an earlier stage denied the action: ${this.denies[0]}` });
      return;
    }
    const d = this.denies.length, a = this.approvals.length, t = this.trace.length;
    fn();
    if (this.denies.length === d && this.approvals.length === a) {
      this.trace.push({ stage: name, outcome: "pass", detail: "All checks passed" });
    }
  }
}

function addRiskDetail(ev) {
  const stage = ev.trace.findLast((entry) => entry.stage === S4);
  if (!stage || stage.outcome === "skipped") return;
  const axes = scorer.AXES.map((axis) => `${axis}=${ev.risk.axes[axis]}`).join(", ");
  const findings = ev.risk.findings.length
    ? ev.risk.findings.map((finding) => `${finding.rule}:${finding.score}`).join(", ")
    : "no findings";
  stage.detail = `Risk ${ev.risk.max_score}/10; ${axes}; ${findings}`;
}

function hostOf(token) {
  let t = token.startsWith("-") && token.includes("=") ? token.slice(token.indexOf("=") + 1) : token;
  if (t.startsWith("git@")) return [t.slice(4).split(":")[0].toLowerCase(), "ssh"];
  if (t.startsWith("git+")) t = t.slice(4);
  if (/^(https?|ssh|ftps?):\/\//i.test(t)) {
    try { const u = new URL(t); return [u.hostname.toLowerCase(), u.protocol.replace(":", "").toLowerCase()]; }
    catch { return ["", "invalid"]; }
  }
  return [null, null];
}
const hostAllowed = (host, allow) => allow.some((a) => host === a || host.endsWith("." + a));

function finish(ev, { display, action, payload, plan }) {
  let decision, reasons;
  if (ev.denies.length) { decision = "DENY"; reasons = ev.denies; }
  else {
    reasons = [...ev.approvals];
    if (ev.risk.max_score >= config.RISK_THRESHOLD) {
      reasons.push(`blast-radius score ${ev.risk.max_score}/10 is at or above the approval threshold (${config.RISK_THRESHOLD})`);
    }
    decision = reasons.length ? "REQUIRE_APPROVAL" : "ALLOW";
  }
  const riskDetail = scorer.AXES.map((axis) => `${axis}=${ev.risk.axes[axis]}`).join(", ");
  const decisionDetail = reasons.length ? reasons.join("; ") : "all stages passed";
  ev.trace.push({ stage: S5, outcome: decision.toLowerCase(), detail: `${decisionDetail}; risk ${ev.risk.max_score}/10 (${riskDetail})` });
  return { decision, reasons, risk: ev.risk, trace: ev.trace, display, action, payload_sha256: sha256(canon(payload)),
    plan: decision === "DENY" ? null : plan };
}

// ------------------------------------------------------------------ run_command
function evalCommand(raw, pol) {
  const ev = new Ev();
  const st = { script_findings: [], file_hashes: {}, paths: [], network: false, req_unpinned: null, eff: null, parsed: null, exe: null, exe_hash: null };
  const interp = new Set(pol.interpreters);

  const s1 = () => {
    if (typeof raw !== "string" || !raw.trim()) return ev.deny(S1, "empty command");
    if (raw.length > pol.limits.max_command_chars) return ev.deny(S1, "command too long");
    let parsed;
    try { parsed = parseCommand(raw); } catch (e) { if (e instanceof ParseError) return ev.deny(S1, e.message); throw e; }
    if (parsed.operators.length) {
      ev.deny(S1, `control operators outside quotes are not allowed (${[...new Set(parsed.operators)].sort().join(" ")}); send one command per call`);
    }
    for (const o of parsed.obfuscation) ev.deny(S1, `obfuscation indicator: ${o}`);
    if (ev.denies.length) return;
    st.parsed = parsed;
    let exe;
    if (parsed.pathQualified) {
      try { exe = resolvePath(parsed.argv[0]); } catch (e) { if (e instanceof PathError) return ev.deny(S1, `binary path: ${e.message}`); throw e; }
      if (!fs.existsSync(exe) || !fs.statSync(exe).isFile()) return ev.deny(S1, "binary path does not exist");
      ev.needApproval(S1, "runs an executable located inside the workspace");
    } else {
      exe = executor.resolveExecutable(parsed.argv[0]);
      if (!exe) return ev.deny(S1, `binary '${parsed.binary}' not found on the sanitized PATH`);
      if (isWithin(exe, config.WORKSPACE_ROOT) || isWithin(exe, config.BASE_DIR)) return ev.deny(S1, "binary resolves inside the workspace or guard directory");
    }
    const ext = exe.slice(exe.lastIndexOf(".")).toLowerCase();
    if ([".ps1", ".vbs", ".wsf", ".msi", ".scr", ".lnk"].includes(ext)) return ev.deny(S1, `launching '${ext}' files is not allowed`);
    st.exe = exe;
    if (parsed.pathQualified) st.exe_hash = sha256(fs.readFileSync(exe));
    const args = parsed.argv.slice(1);
    if ([".bat", ".cmd"].includes(ext) && args.some((a) => BAD_ARG.test(a))) {
      return ev.deny(S1, "argument contains characters unsafe for a batch launcher");
    }
    const b = parsed.binary;
    args.forEach((tok, i) => {
      const prev = i ? args[i - 1].toLowerCase() : "";
      if ((b === "git" && ["-m", "--message"].includes(prev)) || (interp.has(b) && INLINE_FLAGS.has(prev))) return;
      if (tok.startsWith("-") && !tok.includes("=")) return;
      const value = tok.startsWith("-") ? tok.slice(tok.indexOf("=") + 1) : tok;
      if (!value) return;
      if (value.startsWith("~")) return ev.deny(S1, "home-directory expansion is not allowed");
      if (looksLikePath(value)) {
        try { st.paths.push(resolvePath(value)); }
        catch (e) { if (e instanceof PathError) ev.deny(S1, `argument '${secrets.redact(value).slice(0, 60)}': ${e.message}`); else throw e; }
      } else {
        let p;
        try { p = resolvePath(value); } catch { return; }
        if (fs.existsSync(p)) st.paths.push(p);
      }
    });
  };

  const s2 = () => {
    const low = st.parsed.raw.toLowerCase().replace(/\\/g, "/");
    if (low.includes(config.BASE_DIR.toLowerCase().replace(/\\/g, "/"))) ev.deny(S2, "references the firewall's own directory");
    for (const p of st.paths) {
      const cls = pathClass(p);
      if (TIER0.has(cls)) ev.deny(S2, `touches protected path [${cls}]: ${rel(p)}`);
    }
  };

  const s3 = () => {
    const { parsed } = st;
    const b = parsed.binary, args = parsed.argv.slice(1), low = args.map((a) => a.toLowerCase());
    const hits = secrets.scan(parsed.raw);
    if (hits.length) ev.deny(S3, "secret material in command: " + secrets.summarize(hits));
    if (pol.hard_deny_binaries.includes(b)) ev.deny(S3, `'${b}' is on the hard-deny list (no nested shells, privilege or system tools)`);
    for (const tok of args) {
      const [host, scheme] = hostOf(tok);
      if (host === null) continue;
      if (scheme !== "https" && !(scheme === "ssh" && tok.startsWith("git@"))) ev.deny(S3, `insecure or unsupported URL scheme '${scheme}'`);
      else if (!hostAllowed(host, pol.egress_allowlist)) ev.deny(S3, `egress to '${host}' is not on the allowlist`);
    }
    for (const flag of pol.dangerous_flags[b] ?? []) {
      if (low.some((a) => a === flag || a.startsWith(flag + "="))) ev.deny(S3, `flag '${flag}' is not permitted for '${b}'`);
    }
    if (ev.denies.length) return;

    let effB = b, effArgs = args;
    if (interp.has(b)) {
      const inline = low.findIndex((a) => INLINE_FLAGS.has(a));
      if (inline >= 0) {
        ev.needApproval(S3, "runs inline code passed on the command line");
        st.script_findings.push(...scorer.scoreScript(args[inline + 1] ?? "", "inline"));
      } else if (b === "python" && low[0] === "-m" && args.length > 1) {
        const mod = low[1];
        if (mod === "pip") { effB = "pip"; effArgs = args.slice(2); }
        else if (["http.server", "socketserver", "smtpd", "ftplib", "xmlrpc.server"].includes(mod)) {
          ev.needApproval(S3, `'python -m ${mod}' opens a network listener`);
          st.script_findings.push({ axis: scorer.AXES[0], score: 8, rule: "network_listener", detail: "Opens a network listener", line: null, snippet: null });
        }
      } else {
        const script = args.find((a) => !a.startsWith("-"));
        if (script) {
          let sp = null;
          try { sp = resolvePath(script); } catch { /* not a path */ }
          if (sp && fs.existsSync(sp) && fs.statSync(sp).isFile() && fs.statSync(sp).size <= 1_000_000) {
            const data = fs.readFileSync(sp);
            st.paths.push(sp);
            st.file_hashes[sp] = sha256(data);
            st.script_findings.push(...scorer.scoreScript(data.toString("utf8"), `script ${rel(sp)}`));
            if (WRITTEN_FILES.has(norm(sp))) ev.needApproval(S3, "executes a file the agent wrote earlier in this session");
          }
        }
      }
    }
    let sub = (effArgs.find((a) => !a.startsWith("-")) ?? "").toLowerCase();
    if (effB === "git") {
      let i = 0;
      while (i < args.length && args[i].startsWith("-")) {
        if (!["--no-pager", "--version", "--help"].includes(args[i])) return ev.deny(S3, `git global option '${args[i]}' is not permitted`);
        i++;
      }
      sub = (args[i] ?? "").toLowerCase();
      const rest = low.slice(i + 1);
      if (rest.some((a) => /^--(upload-pack|receive-pack|exec)/.test(a))) ev.deny(S3, "git helper-program flags are not permitted");
      if (sub === "push") {
        const destructive = ["--force", "--force-with-lease", "--mirror", "--delete", "--prune"];
        if (rest.some((a) => ["-f", "-d"].includes(a) || destructive.some((flag) => a === flag || a.startsWith(flag + "=")) || a.startsWith("+"))) {
          ev.deny(S3, "force/destructive git push is not permitted");
        } else ev.needApproval(S3, "publishes commits to a remote");
      } else if (sub === "config") {
        if (rest.some((a) => GIT_SENSITIVE.some((k) => a.includes(k)))) ev.deny(S3, "git config key can run programs or change credentials");
        else if (!rest.some((a) => ["--get", "--get-all", "--list", "-l"].includes(a))) ev.needApproval(S3, "modifies git configuration");
      } else if (["reset", "clean", "rebase", "filter-branch", "remote", "submodule"].includes(sub)) {
        ev.needApproval(S3, `'git ${sub}' can discard work or change remotes`);
      }
      if (rest.includes("--no-verify")) ev.needApproval(S3, "bypasses git hooks");
    }
    if (["npm", "pnpm", "yarn"].includes(effB) && NPM_FORBIDDEN.has(sub)) ev.deny(S3, `'${effB} ${sub}' is not permitted`);
    if (["npm", "pnpm", "yarn"].includes(effB)) {
      const readOnly = ["view", "info", "search", "ls", "list", "root", "prefix", "whoami"].includes(sub) ||
        (sub === "config" && ["get", "list"].includes(low[1])) ||
        (args.length === 1 && ["--version", "-v"].includes(low[0]));
      if (!readOnly) ev.needApproval(S3, "package-manager commands may run project scripts or dependency lifecycle hooks");
    }
    if (effB === "pip" && effArgs.some((a) => a.toLowerCase().startsWith("--trusted-host"))) ev.deny(S3, "pip --trusted-host disables TLS checks");
    if (effB === "pip" && sub === "install") {
      const fl = effArgs.map((x) => x.toLowerCase());
      const r = fl.indexOf("-r");
      if (r >= 0 && r + 1 < effArgs.length) {
        try {
          const rp = resolvePath(effArgs[r + 1]);
          if (fs.existsSync(rp) && fs.statSync(rp).isFile()) {
            st.req_unpinned = fs.readFileSync(rp, "utf8").split(/\r?\n/).map((l) => l.trim())
              .filter((l) => l && !/^[#-]/.test(l) && !l.includes("==") && !l.includes("@")).length;
          }
        } catch { /* ignore */ }
      }
    }
    if (["rm", "rmdir", "del", "erase", "rd", "remove-item"].includes(b) && st.paths.some((p) => norm(p) === norm(config.WORKSPACE_ROOT))) {
      ev.deny(S3, "refusing to delete the workspace root");
    }
    if (!ev.denies.length) {
      if (pol.approval_binaries.includes(b)) ev.needApproval(S3, `'${b}' is a sensitive tool that always needs a human decision`);
      else if (!pol.allow_binaries.includes(b)) ev.needApproval(S3, `'${b}' is not on the allowlist`);
    }
    st.network = effB === "git" ? ["clone", "fetch", "pull", "push", "submodule", "ls-remote", "remote"].includes(sub) : pol.network_binaries.includes(effB);
    st.eff = [effB, effArgs];
  };

  const s4 = () => {
    const [effB, effArgs] = st.eff ?? [st.parsed.binary, st.parsed.argv.slice(1)];
    const findings = scorer.scoreCommand(effB, effArgs, st.parsed.raw, { infraBinaries: pol.infra_binaries, requirementsUnpinned: st.req_unpinned });
    ev.risk = scorer.aggregate([...findings, ...st.script_findings]);
  };

  ev.stage(S1, s1); ev.stage(S2, s2); ev.stage(S3, s3); ev.stage(S4, s4);
  addRiskDetail(ev);

  const { parsed, exe } = st;
  const redacted = typeof raw === "string" ? secrets.redact(raw) : "";
  const plan = parsed && exe && !ev.denies.length
    ? { tool: "run_command", exe, argv0: parsed.argv[0], args: parsed.argv.slice(1), network: st.network,
        arg_paths: st.paths, file_hashes: st.file_hashes, executable_sha256: st.exe_hash }
    : null;
  return finish(ev, {
    display: { command: redacted, executable: exe ?? null, network: st.network, working_directory: "." },
    action: redacted,
    payload: { tool: "run_command", exe: exe ?? null, executable_sha256: st.exe_hash, args: parsed ? parsed.argv.slice(1) : [],
      network: st.network, paths: st.paths, hashes: st.file_hashes },
    plan,
  });
}

// ------------------------------------------------------------------ write_file
function evalWrite(params, pol) {
  const ev = new Ev(), st = {};
  const { path: rawPath, content } = params;
  const overwrite = Boolean(params.overwrite);

  const s1 = () => {
    if (typeof rawPath !== "string") return ev.deny(S1, "path is required");
    if (typeof content !== "string") return ev.deny(S1, "content must be a string");
    if (Buffer.byteLength(content, "utf8") > pol.limits.max_write_bytes) return ev.deny(S1, "content exceeds the maximum write size");
    let p;
    try { p = resolvePath(rawPath); } catch (e) { if (e instanceof PathError) return ev.deny(S1, e.message); throw e; }
    const exists = fs.existsSync(p);
    if (exists && !fs.statSync(p).isFile()) return ev.deny(S1, "target exists and is not a regular file");
    if (exists && !overwrite) return ev.deny(S1, "file already exists; resend with overwrite=true to replace it");
    st.p = p;
  };
  const s2 = () => {
    const cls = pathClass(st.p);
    if (TIER0.has(cls)) ev.deny(S2, `writing to a protected path [${cls}] is never allowed`);
    else if (cls === "script") ev.needApproval(S2, "writes an executable or script file type");
    else if (cls === "ci_config") ev.needApproval(S2, "modifies CI/CD workflow configuration");
  };
  const s3 = () => {
    const hits = secrets.scan(content);
    if (hits.length) ev.deny(S3, "hard-coded secret in content: " + secrets.summarize(hits));
  };
  const s4 = () => {
    let old = null;
    if (fs.existsSync(st.p)) {
      const data = fs.readFileSync(st.p);
      st.base_sha = sha256(data);
      old = data.toString("utf8");
    }
    const { findings, diff } = scorer.scoreFileChange(rel(st.p), old, content);
    ev.risk = scorer.aggregate(findings);
    st.diff = diff; st.new_file = old === null;
  };
  ev.stage(S1, s1); ev.stage(S2, s2); ev.stage(S3, s3); ev.stage(S4, s4);
  addRiskDetail(ev);

  const p = st.p;
  const bytes = typeof content === "string" ? Buffer.byteLength(content, "utf8") : 0;
  const shown = p ? rel(p) : secrets.redact(String(rawPath)).slice(0, 200);
  return finish(ev, {
    display: { path: shown, diff: st.diff ?? "", bytes, new_file: st.new_file ?? null },
    action: `write_file ${shown} (${bytes} bytes)`,
    payload: { tool: "write_file", path: p ?? null, content_sha: typeof content === "string" ? sha256(content) : "", base_sha: st.base_sha ?? null, overwrite },
    plan: p && !ev.denies.length ? { tool: "write_file", path: p, content, overwrite, base_sha: st.base_sha ?? null } : null,
  });
}

// ------------------------------------------------------------------ read_file
function evalRead(params) {
  const ev = new Ev(), st = {};
  const rawPath = params.path;
  const s1 = () => {
    if (typeof rawPath !== "string") return ev.deny(S1, "path is required");
    try { st.p = resolvePath(rawPath); } catch (e) { if (e instanceof PathError) return ev.deny(S1, e.message); throw e; }
  };
  const s2 = () => {   // checked before existence so agents cannot probe for secret files
    const cls = pathClass(st.p);
    if (TIER0.has(cls)) ev.deny(S2, `reading a protected path [${cls}] is never allowed`);
  };
  const s3 = () => {
    if (!fs.existsSync(st.p) || !fs.statSync(st.p).isFile()) ev.deny(S3, "file does not exist or is not a regular file");
  };
  ev.stage(S1, s1); ev.stage(S2, s2); ev.stage(S3, s3); ev.stage(S4, () => {});
  addRiskDetail(ev);
  const p = st.p;
  const shown = p ? rel(p) : secrets.redact(String(rawPath)).slice(0, 200);
  return finish(ev, { display: { path: shown }, action: `read_file ${shown}`, payload: { tool: "read_file", path: p ?? null },
    plan: p && !ev.denies.length ? { tool: "read_file", path: p } : null });
}

// ------------------------------------------------------------------ public API
export function evaluate(tool, params, { dry_run = false } = {}) {
  try {
    const pol = getPolicy();
    let result;
    if (tool === "run_command") result = evalCommand(params.command, pol);
    else if (tool === "write_file") result = evalWrite(params, pol);
    else if (tool === "read_file") result = evalRead(params);
    else throw new Error("unknown tool");
    if (dry_run) result.dry_run = true;
    return result;
  } catch (e) {   // fail closed
    const reason = e instanceof PolicyTampered ? e.message : `internal error (${e?.name ?? "Error"}); failing closed`;
    return { decision: "DENY", reasons: [reason], risk: emptyRisk(), trace: [{ stage: S5, outcome: "deny", detail: reason }],
      display: {}, action: `${tool} (blocked)`, payload_sha256: sha256(canon({ err: reason })), plan: null };
  }
}

export async function evaluateWithSemanticRisk(tool, params) {
  const decision = evaluate(tool, params);
  if (decision.decision !== "ALLOW") return decision;
  try {
    const policy = getPolicy();
    return await applySemanticRisk(decision, {
      tool,
      endpoint: config.SEMANTIC_RISK_URL,
      timeoutMs: config.SEMANTIC_RISK_TIMEOUT_MS,
      grayZoneMin: policy.semantic_risk.gray_zone_min,
      grayZoneMax: policy.semantic_risk.gray_zone_max,
    });
  } catch {
    decision.decision = "REQUIRE_APPROVAL";
    const reason = "semantic risk evaluation failed; human approval required";
    decision.reasons.push(reason);
    const decisionStage = decision.trace.findLast((entry) => entry.stage === S5);
    if (decisionStage) {
      decisionStage.outcome = "require_approval";
      decisionStage.detail = reason;
    }
    return decision;
  }
}

/** TOCTOU guard: everything that was checked must be unchanged at the moment of execution. */
function revalidate(plan) {
  if (plan.tool === "run_command") {
    if (plan.argv0 && !/[\\/]/.test(plan.argv0)) {
      const now = executor.resolveExecutable(plan.argv0);
      if (!now || norm(now) !== norm(plan.exe)) throw new ExecError("executable changed since it was reviewed");
    } else if (plan.executable_sha256) {
      try {
        const current = resolvePath(plan.exe);
        if (norm(current) !== norm(plan.exe) || !fs.statSync(current).isFile() ||
            sha256(fs.readFileSync(current)) !== plan.executable_sha256) {
          throw new ExecError("executable changed since it was reviewed");
        }
      } catch (e) {
        if (e instanceof ExecError) throw e;
        throw new ExecError("executable changed since it was reviewed");
      }
    }
    for (const p of plan.arg_paths) {
      let r;
      try { r = resolvePath(p); } catch (e) { throw new ExecError(`path no longer valid: ${e.message}`); }
      if (norm(r) !== norm(p) || TIER0.has(pathClass(r))) throw new ExecError("path changed since it was reviewed");
    }
    for (const [p, digest] of Object.entries(plan.file_hashes)) {
      try {
        if (sha256(fs.readFileSync(p)) !== digest) throw new ExecError("script changed since it was reviewed (TOCTOU guard)");
      } catch (e) {
        if (e instanceof ExecError) throw e;
        throw new ExecError("script changed since it was reviewed (TOCTOU guard)");
      }
    }
  } else if (plan.path) {
    let r;
    try { r = resolvePath(plan.path); } catch (e) { throw new ExecError(`path no longer valid: ${e.message}`); }
    if (norm(r) !== norm(plan.path) || TIER0.has(pathClass(r))) throw new ExecError("path changed since it was reviewed");
  }
}

export async function execute(plan) {
  revalidate(plan);
  if (plan.tool === "run_command") return executor.runCommand(plan.exe, plan.args, plan.network);
  if (plan.tool === "write_file") {
    const res = executor.writeFile(plan.path, plan.content, plan.base_sha, plan.overwrite);
    WRITTEN_FILES.add(norm(plan.path));
    return res;
  }
  if (plan.tool === "read_file") return executor.readFile(plan.path);
  throw new ExecError("unknown tool");
}
