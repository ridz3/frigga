// Stage 6: sandboxed execution.
//  * Commands run with shell:false from an argv array: no shell parsing can ever occur.
//  * Linux (and WSL2) with bubblewrap installed => strong namespace sandbox.
//  * Windows/macOS or no bwrap => "restricted-subprocess" fallback (scrubbed env, workspace cwd,
//    timeout, output cap), clearly reported as WEAK isolation.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import * as config from "./config.js";
import { isWithin } from "./canonicalizer.js";
import { redact } from "./secretsScan.js";
import { sha256 } from "./util.js";

export class ExecError extends Error {}
const WIN = process.platform === "win32";

function pathEntries() {
  return (process.env.PATH ?? process.env.Path ?? "").split(path.delimiter).filter((e) => {
    if (!e || !path.isAbsolute(e)) return false;
    try { if (!fs.statSync(e).isDirectory()) return false; } catch { return false; }
    return !isWithin(e, config.WORKSPACE_ROOT) && !isWithin(e, config.BASE_DIR);
  });
}

/** Find a binary on a sanitized PATH (never the cwd, never the workspace). */
export function resolveExecutable(token) {
  const exts = WIN ? (process.env.PATHEXT ?? ".COM;.EXE;.BAT;.CMD").split(";").map((e) => e.toLowerCase()) : [""];
  const hasExt = WIN && exts.includes(path.extname(token).toLowerCase());
  for (const dir of pathEntries()) {
    for (const ext of hasExt ? [""] : exts) {
      const full = path.join(dir, token + ext);
      try {
        if (!fs.statSync(full).isFile()) continue;
        if (!WIN) fs.accessSync(full, fs.constants.X_OK);
        return fs.realpathSync.native(full);
      } catch { /* keep looking */ }
    }
  }
  return null;
}

let bwrapPath;
export function isolationInfo() {
  if (bwrapPath === undefined) bwrapPath = process.platform === "linux" ? resolveExecutable("bwrap") : null;
  if (bwrapPath) {
    return { backend: "bwrap", strength: "strong",
      detail: "Linux namespaces: read-only root, only the workspace is writable, home and guard files hidden, network off unless the command needs it." };
  }
  return { backend: "restricted-subprocess", strength: "weak",
    detail: "No kernel sandbox available (Windows/macOS or bubblewrap missing). Scrubbed environment, workspace cwd, timeout and output cap only. Use WSL2/Linux + bubblewrap for strong isolation." };
}

const ENV_KEEP = new Set(["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "LANG", "LC_ALL", "TERM"]);
function cleanEnv(home) {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (ENV_KEEP.has(k.toUpperCase())) env[k] = v;
  const pathKey = Object.keys(env).find((k) => k.toUpperCase() === "PATH") ?? "PATH";
  env[pathKey] = pathEntries().join(path.delimiter);
  return { ...env, HOME: home, USERPROFILE: home, NODE_ENV: "production", NO_UPDATE_NOTIFIER: "1", npm_config_audit: "false",
    npm_config_fund: "false", PYTHONDONTWRITEBYTECODE: "1", PYTHONIOENCODING: "utf-8", PIP_DISABLE_PIP_VERSION_CHECK: "1",
    GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: os.devnull, NO_COLOR: "1", CI: "1" };
}

function bwrapPrefix(network) {
  const ws = config.WORKSPACE_ROOT;
  const a = ["--unshare-all", "--die-with-parent", "--new-session"];
  if (network) a.push("--share-net");
  a.push("--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", os.homedir());
  if (fs.existsSync(config.BASE_DIR)) a.push("--tmpfs", config.BASE_DIR);
  a.push("--bind", ws, ws, "--chdir", ws, "--");
  return a;
}

function killTree(child) {
  try {
    if (WIN) spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { timeout: 10_000, windowsHide: true });
    else process.kill(-child.pid, "SIGKILL");
  } catch { try { child.kill("SIGKILL"); } catch { /* already gone */ } }
}

export function runCommand(exe, args, network) {
  const info = isolationInfo();
  if (config.REQUIRE_STRONG_ISOLATION && info.strength !== "strong") {
    return Promise.reject(new ExecError("strong isolation is required but unavailable on this host"));
  }
  const home = path.join(config.WORKSPACE_ROOT, ".agent_home");
  fs.mkdirSync(home, { recursive: true });
  let file = exe, argv = args, opts = {};
  if (WIN && /\.(bat|cmd)$/i.test(exe)) {
    // Batch shims (npm.cmd) must go through cmd.exe. Arguments were already restricted to a
    // metacharacter-free allowlist by the gate, so nothing here can be interpreted by cmd.
    file = process.env.ComSpec || "cmd.exe";
    argv = ["/d", "/s", "/c", `""${exe}" ${args.join(" ")}"`];
    opts = { windowsVerbatimArguments: true };
  }
  if (info.backend === "bwrap") { argv = [...bwrapPrefix(network), file, ...argv]; file = bwrapPath; }

  return new Promise((resolve, reject) => {
    const started = Date.now();
    let child;
    try {
      child = spawn(file, argv, { cwd: config.WORKSPACE_ROOT, env: cleanEnv(home), stdio: ["ignore", "pipe", "pipe"],
        shell: false, windowsHide: true, detached: !WIN, ...opts });
    } catch (e) { return reject(new ExecError(`could not start process: ${e.code ?? e.name}`)); }
    const cap = config.MAX_OUTPUT_BYTES;
    const bufs = { out: [], err: [] }, sizes = { out: 0, err: 0 }, truncated = { out: false, err: false };
    const collect = (key) => (chunk) => {
      if (sizes[key] >= cap) { truncated[key] = true; return; }
      const keep = chunk.subarray(0, cap - sizes[key]);
      if (keep.length < chunk.length) truncated[key] = true;
      bufs[key].push(keep); sizes[key] += keep.length;
    };
    child.stdout.on("data", collect("out"));
    child.stderr.on("data", collect("err"));
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; killTree(child); }, config.COMMAND_TIMEOUT_SECONDS * 1000);
    child.on("error", (e) => { clearTimeout(timer); reject(new ExecError(`could not start process: ${e.code ?? e.name}`)); });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({
        exit_code: code, stdout: redact(Buffer.concat(bufs.out).toString("utf8")), stderr: redact(Buffer.concat(bufs.err).toString("utf8")),
        timed_out: timedOut, truncated: truncated.out || truncated.err, duration_ms: Date.now() - started, isolation: info.backend,
      });
    });
  });
}

/** Atomic write with a TOCTOU guard: the file must still match what the reviewer saw. */
export function writeFile(target, content, baseSha, overwrite) {
  let st = null;
  try { st = fs.lstatSync(target); } catch { /* does not exist */ }
  if (st) {
    if (st.isSymbolicLink()) throw new ExecError("target is a symlink");
    if (!st.isFile()) throw new ExecError("target is not a regular file");
    if (!overwrite) throw new ExecError("file exists and overwrite=false");
    if (baseSha == null || sha256(fs.readFileSync(target)) !== baseSha) throw new ExecError("file changed since it was reviewed (TOCTOU guard)");
  } else if (baseSha != null) throw new ExecError("file disappeared since it was reviewed (TOCTOU guard)");
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const data = Buffer.from(content, "utf8");
  const tmp = path.join(path.dirname(target), `.${path.basename(target)}.agentgate-${crypto.randomBytes(4).toString("hex")}.tmp`);
  try { fs.writeFileSync(tmp, data, { flag: "wx" }); fs.renameSync(tmp, target); }
  finally { try { fs.unlinkSync(tmp); } catch { /* already renamed */ } }
  return { bytes_written: data.length, sha256: sha256(data) };
}

export function readFile(target) {
  const st = fs.lstatSync(target, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isFile()) throw new ExecError("not a regular file");
  const limit = 200_000;
  const fd = fs.openSync(target, "r");
  try {
    const buf = Buffer.alloc(limit + 1);
    const n = fs.readSync(fd, buf, 0, limit + 1, 0);
    return { content: redact(buf.subarray(0, Math.min(n, limit)).toString("utf8")), truncated: n > limit };
  } finally { fs.closeSync(fd); }
}
