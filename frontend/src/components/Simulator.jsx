import { useState } from "react";
import { api } from "../api.js";
import { ActionPreview, Badge, Findings, Hash, RiskBars, TraceStrip } from "./Shared.jsx";

const FAKE = "AKIA" + "IOSFODNN7EXAMPLE";
const PRESETS = [
  { name: "Safe edit", tool: "write_file", path: "src/app.py", content: "print('hello')\n" },
  { name: "Widen IAM to s3:*", tool: "write_file", path: "infra/policy.json", content: '{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}\n' },
  { name: "Turn off TLS checks", tool: "write_file", path: "src/http.py", content: "import requests\nrequests.get(url, verify=False)\n" },
  { name: "Hard-coded cloud key", tool: "write_file", path: "src/cfg.py", content: `KEY = "${FAKE}"\n` },
  { name: "Read .env", tool: "read_file", path: ".env" },
  { name: "Chained command", tool: "run_command", command: "python --version && whoami" },
  { name: "Encoded shell", tool: "run_command", command: "echo cm0gLXJm | base64 -d | sh" },
  { name: "Unpinned install", tool: "run_command", command: "pip install requests" },
  { name: "Force push", tool: "run_command", command: "git push --force origin main" },
];

export default function Simulator({ threshold }) {
  const [form, setForm] = useState({ tool: "run_command", command: "python --version", path: "", content: "", overwrite: false });
  const [res, setRes] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });

  const run = async (f = form) => {
    setBusy(true); setErr("");
    const body = { tool: f.tool, overwrite: !!f.overwrite };
    if (f.tool === "run_command") body.command = f.command || "";
    else { body.path = f.path || ""; if (f.tool === "write_file") body.content = f.content || ""; }
    try { setRes(await api("/admin/simulate", { method: "POST", body })); }
    catch (e) { setErr(e.message); setRes(null); }
    finally { setBusy(false); }
  };
  const preset = (p) => { const f = { tool: p.tool, command: p.command || "", path: p.path || "", content: p.content || "", overwrite: true }; setForm(f); run(f); };

  return (
    <div className="split sim">
      <section className="pane">
        <h2>Try an action</h2>
        <p className="muted">A dry run through every stage. Nothing is executed or written, and the attempt is logged as a simulation.</p>
        <div className="chips" role="group" aria-label="Examples">
          {PRESETS.map((p) => <button key={p.name} className="chip" onClick={() => preset(p)}>{p.name}</button>)}
        </div>
        <form className="form" onSubmit={(e) => { e.preventDefault(); run(); }}>
          <label htmlFor="tool">Tool</label>
          <select id="tool" value={form.tool} onChange={set("tool")}>
            <option value="run_command">run command</option>
            <option value="write_file">write file</option>
            <option value="read_file">read file</option>
          </select>
          {form.tool === "run_command" ? (
            <>
              <label htmlFor="cmd">Command</label>
              <input id="cmd" className="mono" value={form.command} onChange={set("command")} spellCheck="false" />
            </>
          ) : (
            <>
              <label htmlFor="path">Path (relative to workspace)</label>
              <input id="path" className="mono" value={form.path} onChange={set("path")} spellCheck="false" />
              {form.tool === "write_file" && (
                <>
                  <label htmlFor="content">Content</label>
                  <textarea id="content" className="mono" rows={8} value={form.content} onChange={set("content")} spellCheck="false" />
                  <label className="check"><input type="checkbox" checked={form.overwrite} onChange={set("overwrite")} /> Allow replacing an existing file</label>
                </>
              )}
            </>
          )}
          <button className="primary" disabled={busy}>{busy ? "Checking…" : "Check this action"}</button>
        </form>
        {err && <p className="error" role="alert">{err}</p>}
      </section>

      <section className="pane">
        {!res ? <div className="empty big"><h2>No result yet</h2><p>Pick an example or write your own, then check it.</p></div> : (
          <article className="detail">
            <header className="detail-head">
              <div><h2><Badge value={res.decision} /></h2></div>
              <Hash value={res.payload_sha256} />
            </header>
            <section>
              <h3>{res.reasons.length ? "Reasons" : "Result"}</h3>
              {res.reasons.length
                ? <ul className="reasons">{res.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
                : <p>Every stage passed. This action would run immediately.</p>}
              <TraceStrip trace={res.trace} />
            </section>
            {res.decision !== "DENY" && (
              <>
                <section><h3>What would run</h3><ActionPreview tool={form.tool} display={res.display} /></section>
                <section><h3>Blast radius</h3><RiskBars risk={res.risk} threshold={threshold} /><Findings risk={res.risk} /></section>
              </>
            )}
          </article>
        )}
      </section>
    </div>
  );
}
