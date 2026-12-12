// Stage 1: canonicalization. Never inspect raw strings; resolve them first.
//  * Paths are resolved with realpath semantics and must stay inside the workspace.
//  * Commands are tokenized by our own quote-aware tokenizer (no shell is ever invoked),
//    so subshells, pipes, redirects and variable expansion simply cannot run.
import fs from "node:fs";
import path from "node:path";
import * as config from "./config.js";

export class PathError extends Error {}
export class ParseError extends Error {}

const WIN = process.platform === "win32";
export const norm = (p) => (WIN ? String(p).toLowerCase() : String(p));

export function isWithin(child, parent) {
  const c = norm(path.resolve(child));
  const p = norm(path.resolve(parent)).replace(/[\\/]+$/, "");
  return c === p || c.startsWith(p + path.sep);
}

const RESERVED = new Set(["con", "prn", "aux", "nul",
  ...Array.from({ length: 9 }, (_, i) => `com${i + 1}`), ...Array.from({ length: 9 }, (_, i) => `lpt${i + 1}`)]);
const SECRET_NAMES = new Set([".env", ".npmrc", ".pypirc", ".netrc", ".git-credentials", "id_rsa", "id_dsa",
  "id_ecdsa", "id_ed25519", "credentials", "credentials.json", "secrets.json", "terraform.tfvars", "kubeconfig"]);
const SECRET_SUFFIX = new Set([".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore", ".jks", ".tfstate"]);
const SECRET_DIRS = new Set([".ssh", ".aws", ".gnupg", ".azure", ".kube", ".docker"]);
const SCRIPT_SUFFIX = new Set([".bat", ".cmd", ".ps1", ".vbs", ".sh", ".exe", ".dll", ".msi", ".lnk", ".scr", ".com", ".jar"]);

/** realpath of the deepest existing ancestor, plus the not-yet-existing remainder. */
function realpathDeepest(p) {
  let cur = p;
  const rest = [];
  for (;;) {
    try {
      return path.join(fs.realpathSync.native(cur), ...rest.reverse());
    } catch (e) {
      if (e.code !== "ENOENT" && e.code !== "ENOTDIR") throw new PathError("cannot resolve path");
      const parent = path.dirname(cur);
      if (parent === cur) throw new PathError("cannot resolve path");
      rest.push(path.basename(cur));
      cur = parent;
    }
  }
}

/** Resolve an agent-supplied path to a real path inside the workspace, or throw PathError. */
export function resolvePath(raw) {
  if (typeof raw !== "string" || !raw.trim()) throw new PathError("empty path");
  if (raw.includes("\0")) throw new PathError("null byte in path");
  if (raw.length > 1024) throw new PathError("path too long");
  if (raw.startsWith("\\\\") || raw.startsWith("//")) throw new PathError("UNC/network paths are not allowed");
  if (/^[A-Za-z]:(?![\\/])/.test(raw)) throw new PathError("drive-relative paths are not allowed");
  const rest = /^[A-Za-z]:/.test(raw) ? raw.slice(2) : raw;
  if (rest.includes(":")) throw new PathError("':' is not allowed in paths (alternate data streams)");
  if (!WIN && raw.includes("\\")) throw new PathError("backslashes are not allowed in paths on this platform");
  for (const part of raw.split(/[\\/]+/)) {
    if (part === "..") throw new PathError("parent-directory segments ('..') are not allowed");
    if (part === "" || part === ".") continue;
    if (RESERVED.has(part.split(".")[0].trim().toLowerCase())) throw new PathError("reserved device name in path");
    if (/[ .]$/.test(part)) throw new PathError("trailing dot/space in path component");
  }
  const candidate = path.isAbsolute(raw) ? raw : path.join(config.WORKSPACE_ROOT, raw);
  const lexical = path.resolve(candidate);
  const real = realpathDeepest(lexical);
  if (!isWithin(real, config.WORKSPACE_ROOT)) throw new PathError("path escapes the workspace");
  // A symlink/junction anywhere in the path makes lexical and real paths differ.
  if (norm(lexical) !== norm(real)) throw new PathError("symlink or junction in path");
  return real;
}

export function rel(p) {
  const r = path.relative(config.WORKSPACE_ROOT, p).replace(/\\/g, "/");
  return r === "" ? "." : r.startsWith("..") ? p : r;
}

/** Tier-0 classification: self, secret, git_hooks, git_config are hard-blocked. */
export function pathClass(resolved) {
  if (isWithin(resolved, config.BASE_DIR)) return "self";
  if (!isWithin(resolved, config.WORKSPACE_ROOT)) return "self";
  const parts = path.relative(config.WORKSPACE_ROOT, resolved).split(/[\\/]+/).filter(Boolean).map((s) => s.toLowerCase());
  const name = parts[parts.length - 1] ?? "";
  if (parts.some((s) => SECRET_DIRS.has(s))) return "secret";
  if (SECRET_NAMES.has(name) || (name.startsWith(".env.") && !["example", "sample", "template"].includes(name.split(".").pop()))) return "secret";
  if (SECRET_SUFFIX.has(path.extname(name))) return "secret";
  const g = parts.indexOf(".git");
  if (g >= 0) {
    const next = parts[g + 1] ?? "";
    if (next === "hooks") return "git_hooks";
    if (next === "config" || next === "info") return "git_config";
  }
  if (parts.length >= 2 && parts[0] === ".github" && parts[1] === "workflows") return "ci_config";
  if (SCRIPT_SUFFIX.has(path.extname(name))) return "script";
  return null;
}

// ---------------------------------------------------------------- commands
const OBFUSCATION = [
  [/\$\(|\$\{|`/, "command or variable substitution"],
  [/%[A-Za-z_][A-Za-z0-9_]*%/, "cmd.exe variable expansion"],
  [/\$env:/i, "PowerShell environment access"],
  [/\bbase64\b|frombase64string|(^|\s)-enc(odedcommand)?(\s|$)/i, "encoded payload"],
  [/\b(eval|iex|invoke-expression)\b/i, "dynamic evaluation"],
  [/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/, "escape-sequence encoding"],
];

export function normalizeBinary(token) {
  let name = token.replace(/\\/g, "/").split("/").pop().toLowerCase();
  for (const ext of [".exe", ".com", ".bat", ".cmd"]) {
    if (name.endsWith(ext)) { name = name.slice(0, -ext.length); break; }
  }
  if (/^python\d*(\.\d+)*$/.test(name)) return "python";
  if (/^pip\d*(\.\d+)*$/.test(name)) return "pip";
  return name;
}

/** Quote-aware split. No escapes, no expansion. Returns { tokens, ops } (ops = operators outside quotes). */
export function tokenize(raw) {
  const tokens = [], ops = [];
  let cur = "", quote = null, has = false;
  for (const ch of raw) {
    if (quote) {
      if (ch === quote) quote = null; else cur += ch;
    } else if (ch === "\n" || ch === "\r") ops.push("newline");
    else if (ch === '"' || ch === "'") { quote = ch; has = true; }
    else if (/\s/.test(ch)) { if (has || cur) { tokens.push(cur); cur = ""; has = false; } }
    else if ("|&;<>`".includes(ch)) ops.push(ch);
    else cur += ch;
  }
  if (quote) throw new ParseError("unterminated quote");
  if (has || cur) tokens.push(cur);
  return { tokens, ops };
}

export function parseCommand(raw) {
  const { tokens, ops } = tokenize(raw);
  if (!tokens.length) throw new ParseError("empty command");
  const obfuscation = OBFUSCATION.filter(([rx]) => rx.test(raw)).map(([, label]) => label);
  if (/[^\x00-\x7F]/.test(tokens[0])) obfuscation.push("non-ASCII characters in binary name (homoglyph risk)");
  return {
    raw, argv: tokens, binary: normalizeBinary(tokens[0]),
    pathQualified: tokens[0].includes("/") || tokens[0].includes("\\"), operators: ops, obfuscation,
  };
}

export function looksLikePath(value) {
  if (/^(https?:\/\/|git\+|ssh:\/\/|git@)/.test(value)) return false;
  return /[\\/]/.test(value) || value.startsWith(".") || value.startsWith("~") || /^[A-Za-z]:/.test(value);
}
