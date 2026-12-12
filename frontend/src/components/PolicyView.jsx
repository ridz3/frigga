import { useEffect, useState } from "react";
import { api } from "../api.js";
import { Hash } from "./Shared.jsx";

const Group = ({ title, note, items }) => (
  <section className="policy-group">
    <h3>{title}</h3>
    {note && <p className="muted small">{note}</p>}
    <div className="chips static">{items.map((i) => <code key={i} className="chip">{i}</code>)}</div>
  </section>
);

export default function PolicyView() {
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => { api("/admin/policy").then(setD).catch((e) => setErr(e.message)); }, []);
  if (err) return <p className="error">{err}</p>;
  if (!d) return <p className="muted">Loading…</p>;
  const p = d.policy;
  return (
    <section className="pane wide">
      <header className="detail-head">
        <div>
          <h2>Policy</h2>
          <p className="muted small">Read-only here, on purpose. Edit <code>backend/policies/default.json</code> on disk and restart. If the file changes while the server runs, every action is denied until you do.</p>
        </div>
        <div className="small">sha256 <Hash value={d.sha256} n={16} /></div>
      </header>
      <p>Actions scoring <strong>{d.threshold}</strong> or higher on any risk axis need your approval.</p>
      <Group title="Never allowed" note="Nested shells, privilege escalation, network tools and system administration." items={p.hard_deny_binaries} />
      <Group title="Allowed without asking" note="Still subject to path, secret, egress and blast-radius checks." items={p.allow_binaries} />
      <Group title="Always needs your approval" items={p.approval_binaries} />
      <Group title="Network egress allowlist" note="Any other host is denied." items={p.egress_allowlist} />
      <Group title="Interpreters" note="Inline code and agent-written scripts need approval." items={p.interpreters} />
    </section>
  );
}
