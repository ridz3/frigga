import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { ActionPreview, Badge, Findings, Hash, RiskBars, TraceStrip } from "./Shared.jsx";

function useCountdown(expires, offset) {
  const [left, setLeft] = useState(0);
  useEffect(() => {
    const tick = () => setLeft(Math.max(0, Math.floor(expires - (Date.now() / 1000 + offset))));
    tick();
    const t = setInterval(tick, 1000);
    return () => clearInterval(t);
  }, [expires, offset]);
  return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}

function Detail({ item, offset, threshold, onDecided }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const left = useCountdown(item.expires, offset);

  useEffect(() => { setNote(""); setError(""); setResult(null); }, [item.id]);

  const decide = async (action) => {
    setBusy(true); setError("");
    try {
      // Echoing the payload hash binds the decision to exactly what is on screen.
      const r = await api(`/admin/decide/${item.id}`, {
        method: "POST", body: { action, payload_sha256: item.payload_sha256, note },
      });
      setResult(r);
      onDecided();
    } catch (e) { setError(e.message); onDecided(); }
    finally { setBusy(false); }
  };

  return (
    <article className="detail">
      <header className="detail-head">
        <div>
          <h2>{item.tool.replace("_", " ")}</h2>
          <p className="muted small">Session {item.session_id} · expires in <strong>{left}</strong></p>
        </div>
        <Hash value={item.payload_sha256} />
      </header>

      <section>
        <h3>Why it stopped</h3>
        <ul className="reasons">{item.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
        <TraceStrip trace={item.trace} />
      </section>

      <section>
        <h3>What would run</h3>
        <ActionPreview tool={item.tool} display={item.display} />
      </section>

      <section>
        <h3>Blast radius</h3>
        <RiskBars risk={item.risk} threshold={threshold} />
        <Findings risk={item.risk} />
      </section>

      {result ? (
        <section className="outcome">
          <h3>Outcome</h3>
          <p>Status: <Badge value={result.status} /></p>
          {result.result && <pre className="cmd">{JSON.stringify(result.result, null, 2)}</pre>}
        </section>
      ) : (
        <section className="decide">
          <label htmlFor="note">Note for the audit log (optional)</label>
          <input id="note" value={note} maxLength={300} onChange={(e) => setNote(e.target.value)} />
          {error && <p className="error" role="alert">{error}</p>}
          <div className="actions">
            <button className="danger" disabled={busy} onClick={() => decide("deny")}>Deny</button>
            <button className="primary" disabled={busy} onClick={() => decide("approve")}>Approve and run</button>
          </div>
          <p className="muted small">
            Approving re-checks the action first. If the file or command changed since the agent proposed it, the approval is voided.
          </p>
        </section>
      )}
    </article>
  );
}

export default function Approvals({ threshold }) {
  const [data, setData] = useState({ pending: [], recent: [], server_time: 0 });
  const [sel, setSel] = useState(null);
  const [err, setErr] = useState("");
  const offset = useRef(0);

  const load = useCallback(async () => {
    try {
      const d = await api("/admin/pending");
      offset.current = d.server_time - Date.now() / 1000;
      setData(d); setErr("");
    } catch (e) { setErr(e.message); }
  }, []);

  useEffect(() => { load(); const t = setInterval(load, 2500); return () => clearInterval(t); }, [load]);

  const current = data.pending.find((p) => p.id === sel) || data.pending[0];

  return (
    <div className="split">
      <aside className="queue" aria-label="Pending approvals">
        <h2>Waiting for you <span className="count">{data.pending.length}</span></h2>
        {err && <p className="error">{err}</p>}
        {!data.pending.length && (
          <p className="empty">Nothing is waiting. When the agent tries something risky, it shows up here. Try the Simulator to see how.</p>
        )}
        <ul>
          {data.pending.map((p) => (
            <li key={p.id}>
              <button className={`q-item ${current?.id === p.id ? "on" : ""}`} onClick={() => setSel(p.id)}>
                <span className="q-title">{p.display.command || p.display.path}</span>
                <span className="q-meta">
                  <span>{p.tool.replace("_", " ")}</span>
                  <span className={`score ${p.risk.max_score >= threshold ? "hot" : ""}`}>risk {p.risk.max_score}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
        {data.recent.length > 0 && (
          <>
            <h3 className="recent-h">Recently decided</h3>
            <ul className="recent">
              {data.recent.slice(0, 8).map((r) => (
                <li key={r.id}><Badge value={r.status} /> <span className="muted small">{r.tool.replace("_", " ")}</span></li>
              ))}
            </ul>
          </>
        )}
      </aside>
      <section className="pane">
        {current
          ? <Detail key={current.id} item={current} offset={offset.current} threshold={threshold} onDecided={load} />
          : <div className="empty big"><h2>All clear</h2><p>No actions are waiting for a decision.</p></div>}
      </section>
    </div>
  );
}
