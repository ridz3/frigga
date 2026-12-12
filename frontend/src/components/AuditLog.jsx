import { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import { Badge, Hash } from "./Shared.jsx";

export default function AuditLog() {
  const [items, setItems] = useState([]);
  const [head, setHead] = useState(null);
  const [verify, setVerify] = useState(null);
  const [err, setErr] = useState("");
  const [more, setMore] = useState(true);

  const load = useCallback(async (before) => {
    try {
      const d = await api(`/admin/audit?limit=50${before ? `&before_id=${before}` : ""}`);
      setHead(d.head);
      setItems((cur) => (before ? [...cur, ...d.items] : d.items));
      setMore(d.items.length === 50);
      setErr("");
    } catch (e) { setErr(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const check = async () => {
    setVerify({ busy: true });
    try { setVerify(await api("/admin/audit/verify")); } catch (e) { setVerify({ error: e.message }); }
  };

  return (
    <section className="pane wide">
      <header className="detail-head">
        <div>
          <h2>Audit ledger</h2>
          <p className="muted small">Append-only and hash-chained. Each row commits to the one before it, so edits are detectable. Contents and secrets are never stored, only redacted summaries and hashes.</p>
        </div>
        <div className="actions">
          <button onClick={() => load()}>Refresh</button>
          <button className="primary" onClick={check} disabled={verify?.busy}>Verify chain</button>
        </div>
      </header>
      {verify && !verify.busy && (
        <div className={`banner ${verify.error ? "bad" : verify.ok ? "good" : "bad"}`} role="status">
          {verify.error ? verify.error
            : verify.ok ? `Chain intact: ${verify.checked} entries verified.`
            : `Chain broken at entry ${verify.broken_at_id}. The log was altered after it was written.`}
        </div>
      )}
      {head && <p className="muted small">Latest entry #{head.id} <Hash value={head.row_hash} n={16} /> Save this value somewhere the agent cannot reach to detect log truncation.</p>}
      {err && <p className="error">{err}</p>}
      <div className="scroll">
        <table className="table">
          <thead><tr><th>#</th><th>Time</th><th>Result</th><th>Tool</th><th>Action</th><th>Risk</th><th>Entry hash</th></tr></thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.id}>
                <td className="mono small">{r.id}</td>
                <td className="small nowrap">{new Date(r.ts).toLocaleString()}</td>
                <td><Badge value={r.decision} /></td>
                <td className="small nowrap">{r.tool.replace("_", " ")}</td>
                <td className="mono small clip" title={`${r.action}\n${r.reason}`}>{r.action}<div className="muted">{r.reason}</div></td>
                <td className="mono small">{r.risk?.max_score ?? ""}</td>
                <td><Hash value={r.row_hash} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {more && items.length > 0 && <button onClick={() => load(items[items.length - 1].id)}>Load older entries</button>}
    </section>
  );
}
