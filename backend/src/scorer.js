// Stage 4: semantic blast-radius scoring (rule-based, deterministic, no model, no network).
// Scores four axes from 0 to 10 using the diff for files and the parsed command for shell actions.
import { createTwoFilesPatch, structuredPatch } from "diff";
import { redact } from "./secretsScan.js";

export const AXES = ["infrastructure_exposure", "data_destruction", "secret_leakage", "supply_chain"];
const [I, D, S, P] = AXES;

export const isGrayZoneScore = (score, min, max) =>
  Number.isInteger(score) && Number.isInteger(min) && Number.isInteger(max) && score >= min && score <= max;

// [axis, score, rule id, regex, description]
const RULES = [
  [I, 9, "iam_wildcard_action", /"?Action"?\s*[:=]\s*\[?\s*"(\*|[a-z0-9-]+:\*)"/i, "IAM policy grants wildcard actions"],
  [I, 9, "principal_wildcard", /"Principal"\s*:\s*("\*"|\{\s*"AWS"\s*:\s*"\*")/i, "Resource policy open to any principal"],
  [I, 9, "open_cidr", /0\.0\.0\.0\/0/, "Network rule open to the whole internet"],
  [I, 7, "bind_all_interfaces", /0\.0\.0\.0(?!\/)/, "Service bound to all network interfaces"],
  [I, 7, "cors_wildcard", /(allow_origins|access-control-allow-origin|cors)[^\n]{0,40}["']\*["']/i, "CORS allows any origin"],
  [I, 8, "tls_verification_off",
    /verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|_create_unverified_context|CERT_NONE|--insecure\b/i,
    "TLS certificate verification disabled"],
  [I, 8, "privileged_container",
    /privileged\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|--privileged|allowPrivilegeEscalation\s*:\s*true|runAsUser\s*:\s*0\b/i,
    "Container runs with elevated privileges"],
  [I, 7, "world_writable", /chmod\s+(-R\s+)?0?777|os\.chmod\([^)]*0o?777|fs\.chmod(Sync)?\([^)]*0o?777/, "World-writable permissions"],
  [I, 7, "auth_disabled", /require_auth\s*=\s*False|auth(entication)?_enabled\s*[:=]\s*false/i, "Authentication disabled"],
  [I, 6, "shell_exec_primitive",
    /os\.system\(|subprocess\.[a-z_]+\([^\n]*shell\s*=\s*True|child_process|shell\s*:\s*true|Runtime\.getRuntime\(\)\.exec/, "Shell execution primitive"],
  [I, 5, "hook_bypass", /--no-verify\b/, "Git hook verification bypassed"],
  [I, 4, "debug_enabled", /^\s*DEBUG\s*=\s*True/, "Debug mode enabled"],

  [D, 9, "sql_drop", /\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b/i, "Destructive SQL (DROP/TRUNCATE)"],
  [D, 9, "mongo_drop", /\.(dropDatabase|drop)\(\s*\)|deleteMany\(\s*\{\s*\}\s*\)/, "Drops a collection or deletes all documents"],
  [D, 8, "sql_delete_all", /\bDELETE\s+FROM\s+\w+\s*(;|"|'|$)/i, "DELETE without WHERE"],
  [D, 8, "sql_alter_drop", /ALTER\s+TABLE\s+\w+\s+DROP\b/i, "Schema column/constraint drop"],
  [D, 8, "recursive_delete",
    /\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|Remove-Item\s[^\n]*-Recurse|rmdir\s+\/s|del\s+\/[sfq]|\brd\s+\/s/i, "Recursive forced delete"],
  [D, 6, "rmtree", /shutil\.rmtree|os\.removedirs|fs\.rm(Sync)?\([^)]*recursive|fs\.rmdir(Sync)?\([^)]*recursive/, "Recursive delete in code"],
  [D, 10, "disk_destroy", /\bmkfs\b|\bdd\s+if=|format\s+[a-zA-Z]:/, "Disk-level destructive command"],
  [D, 9, "force_push", /git\s+push\s[^\n]*(--force|\s-f\b)/, "Forced git push rewrites history"],

  [S, 7, "log_environment", /(print|console\.log|log(ger)?\.\w+|logging\.\w+)\s*\([^\n]*(os\.environ|process\.env)/i, "Environment variables sent to logs/output"],
  [S, 8, "dump_environment", /(json\.dumps|print|repr|str|JSON\.stringify|console\.log)\(\s*(dict\()?(os\.environ|process\.env)\s*\)/i, "Entire environment dumped"],
  [S, 6, "log_secret_name",
    /(print|console\.log|log(ger)?\.\w+|logging\.\w+)\s*\([^\n]*(password|passwd|secret|token|api[_-]?key|authorization)/i,
    "Credential-like variable written to logs/output"],
  [S, 6, "sensitive_file_reference", /(\.env\b|id_rsa|\.aws[/\\]credentials|\.ssh[/\\]|\.npmrc|\.pypirc)/i, "References a credential file"],
  [S, 5, "outbound_call",
    /requests\.(post|put)|urllib\.request\.urlopen|\bfetch\(|axios\.(post|put)|Invoke-(WebRequest|RestMethod)/i, "Outbound network call (possible exfiltration path)"],

  [P, 10, "pipe_to_shell", /(curl|wget|iwr|Invoke-WebRequest)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\|\s*iex\b/i, "Downloads and executes remote code"],
  [P, 9, "remote_exec", /(exec|eval)\([^\n]*(urlopen|requests\.get|fetch)/i, "Executes code fetched at runtime"],
  [P, 9, "decoded_exec",
    /(base64\.b64decode|atob|FromBase64String|Buffer\.from\([^)]*base64)[^\n]*(exec|eval|iex|Invoke-Expression|Function\()|exec\(\s*base64/i, "Executes an encoded payload"],
  [P, 9, "insecure_index", /(--index-url|--extra-index-url|-i)\s+http:\/\/|--trusted-host|registry\s*=\s*http:\/\//i, "Package index over plain HTTP or trusted-host override"],
];

const scanLines = (lines, prefix = "") => {
  const out = [];
  for (const [lineno, text] of lines) {
    for (const [axis, score, rule, rx, detail] of RULES) {
      if (rx.test(text)) out.push({ axis, score, rule: prefix + rule, detail, line: lineno, snippet: redact(text.trim()).slice(0, 120) });
    }
  }
  return out;
};

function addedLines(oldText, newText) {
  if (oldText === null) return newText.split(/\r?\n/).map((t, i) => [i + 1, t]);
  const patch = structuredPatch("a", "b", oldText, newText, "", "", { context: 2 });
  const out = [];
  for (const h of patch.hunks) {
    let n = h.newStart;
    for (const l of h.lines) {
      if (l[0] === "+") out.push([n++, l.slice(1)]);
      else if (l[0] === " ") n++;
    }
  }
  return out;
}

export function scoreFileChange(relpath, oldText, newText) {
  const added = addedLines(oldText, newText);
  const findings = scanLines(added);
  const name = relpath.toLowerCase().split("/").pop();
  if (/^requirements[\w.-]*\.txt$/.test(name)) {
    for (const [n, text] of added) {
      const t = text.trim();
      if (t && !/^(#|-r|-c|--)/.test(t) && !t.includes("==") && !t.includes("@")) {
        findings.push({ axis: P, score: 6, rule: "unpinned_dependency", detail: "Dependency added without an exact version", line: n, snippet: t.slice(0, 120) });
      }
    }
  }
  if (name === "package.json") {
    for (const [n, text] of added) {
      if (/"\s*:\s*"(\*|latest|git\+[^"]*|https?:\/\/[^"]*)"/.test(text)) {
        findings.push({ axis: P, score: 7, rule: "unpinned_npm_dependency", detail: "npm dependency is unpinned or fetched from a URL", line: n, snippet: text.trim().slice(0, 120) });
      }
      if (/"(pre|post)?install"\s*:\s*"[^"]*(curl|wget|node\s|sh\s|powershell)/.test(text)) {
        findings.push({ axis: P, score: 8, rule: "install_script", detail: "Install lifecycle script runs code", line: n, snippet: text.trim().slice(0, 120) });
      }
    }
  }
  if (oldText) {
    const oldN = oldText.split("\n").length, newN = newText.split("\n").length;
    const removed = Math.max(0, oldN - newN);
    if (oldN >= 20 && removed >= 50 && removed / oldN >= 0.6) {
      findings.push({ axis: D, score: 7, rule: "large_deletion", detail: `Removes ${removed} of ${oldN} lines (${Math.floor((removed * 100) / oldN)}%)`, line: null, snippet: null });
    }
  }
  let diff = createTwoFilesPatch(oldText === null ? "/dev/null" : `a/${relpath}`, `b/${relpath}`, oldText ?? "", newText, "", "", { context: 2 })
    .replace(/^=+\n/, "");
  diff = redact(diff);
  const lines = diff.split("\n");
  if (lines.length > 400) diff = lines.slice(0, 400).join("\n") + `\n... (${lines.length - 400} more lines truncated)`;
  return { findings, diff };
}

export const scoreScript = (text, label) => scanLines(text.split(/\r?\n/).map((t, i) => [i + 1, t]), `${label}:`);

export function scoreCommand(binary, args, raw, { infraBinaries, requirementsUnpinned = null }) {
  const f = [];
  const add = (axis, score, rule, detail) => f.push({ axis, score, rule, detail, line: null, snippet: null });
  const flags = new Set(args.map((a) => a.toLowerCase()));
  const sub = (args.find((a) => !a.startsWith("-")) ?? "").toLowerCase();
  const recursive = ["-r", "-rf", "-fr", "-recurse", "/s", "--recursive"].some((x) => flags.has(x)) ||
    (binary === "rm" && args.some((a) => a.startsWith("-") && !a.startsWith("--") && a.toLowerCase().includes("r")));
  if (["rm", "rmdir", "del", "erase", "rd", "remove-item"].includes(binary)) {
    add(D, recursive ? 8 : 5, "delete_command", recursive ? "Recursive delete" : "File deletion");
  }
  if (["mv", "move"].includes(binary)) add(D, 5, "move_command", "Moves or renames files (overwrite risk)");
  if (infraBinaries.includes(binary)) add(I, 8, "infra_tool", `'${binary}' can change cloud or cluster infrastructure`);
  if (["kill", "taskkill", "chmod"].includes(binary)) add(I, 6, "system_mutation", `'${binary}' changes system state`);
  if (["curl", "wget"].includes(binary)) add(P, 5, "remote_fetch", "Downloads content from the network");
  if (binary === "git") {
    if (sub === "push") add(I, 6, "git_push", "Publishes commits to a remote");
    if (["reset", "clean", "rebase", "filter-branch"].includes(sub)) add(D, 7, "git_history_or_worktree_rewrite", `'git ${sub}' can discard work`);
  }
  if (["pip", "npm", "pnpm", "yarn", "cargo", "go"].includes(binary)) {
    const installing = ["install", "i", "add", "get"].includes(sub);
    if (["npm", "pnpm", "yarn"].includes(binary) && sub === "ci") add(P, 3, "locked_install", "Installs from lockfile");
    else if (installing) {
      const pkgs = args.slice(1).filter((a) => !a.startsWith("-") && !/^(http|git\+)/.test(a));
      const pinned = pkgs.length > 0 && pkgs.every((a) => a.includes("==") || a.replace(/^@/, "").includes("@"));
      if (flags.has("-r") || flags.has("--requirement")) {
        const bad = requirementsUnpinned ?? 0;
        add(P, bad ? 6 : 3, "requirements_install", bad ? `${bad} unpinned requirement(s)` : "Installs from requirements file");
      } else if (!pkgs.length) add(P, 2, "bare_install", "Installs project dependencies");
      else add(P, pinned ? 3 : 7, pinned ? "pinned_install" : "unpinned_install", pinned ? "Installs pinned packages" : "Installs packages without exact versions");
      if (args.some((a) => a.startsWith("git+"))) add(P, 7, "vcs_install", "Installs code directly from a repository");
    }
  }
  if (binary === "npx") add(P, 8, "npx_remote_exec", "npx downloads and runs a package");
  f.push(...scanLines([[1, raw]]));
  return f;
}

export function aggregate(findings) {
  const axes = Object.fromEntries(AXES.map((a) => [a, 0]));
  for (const axis of AXES) {
    const hits = findings.filter((x) => x.axis === axis).map((x) => x.score);
    if (hits.length) axes[axis] = Math.min(10, Math.max(...hits) + (hits.length > 1 ? 1 : 0));
  }
  return {
    axes, max_score: findings.length ? Math.max(...Object.values(axes)) : 0,
    findings: [...findings].sort((a, b) => b.score - a.score),
  };
}
