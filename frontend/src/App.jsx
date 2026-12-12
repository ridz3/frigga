import { useCallback, useEffect, useState } from "react";
import { api, setToken, setUnauthorizedHandler } from "./api.js";
import Login from "./components/Login.jsx";
import Approvals from "./components/Approvals.jsx";
import Simulator from "./components/Simulator.jsx";
import AuditLog from "./components/AuditLog.jsx";
import PolicyView from "./components/PolicyView.jsx";
import { Hash } from "./components/Shared.jsx";

const NAV = [
  ["approvals", "Approvals"],
  ["simulator", "Simulator"],
  ["audit", "Audit ledger"],
  ["policy", "Policy"],
];

export default function App() {
  const [authed, setAuthed] = useState(false);
  const [status, setStatus] = useState(null);
  const [diagnostics, setDiagnostics] = useState(null);
  const [view, setView] = useState("approvals");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const logout = useCallback(() => { setToken(null); setAuthed(false); setStatus(null); setDiagnostics(null); }, []);
  useEffect(() => setUnauthorizedHandler(() => { logout(); setError("Session ended. Enter the token again."); }), [logout]);

  const login = async (token) => {
    setBusy(true); setError("");
    setToken(token);
    try {
      const [nextStatus, nextDiagnostics] = await Promise.all([
        api("/admin/status"),
        api("/admin/diagnostics"),
      ]);
      setStatus(nextStatus);
      setDiagnostics(nextDiagnostics);
      setAuthed(true);
    }
    catch (e) { setToken(null); setError(e.status === 401 ? "That token was not accepted." : e.message || "Cannot reach the backend on 127.0.0.1:8000."); }
    finally { setBusy(false); }
  };

  useEffect(() => {
    if (!authed) return;
    const t = setInterval(() => {
      Promise.all([api("/admin/status"), api("/admin/diagnostics")])
        .then(([nextStatus, nextDiagnostics]) => { setStatus(nextStatus); setDiagnostics(nextDiagnostics); })
        .catch(() => {});
    }, 5000);
    return () => clearInterval(t);
  }, [authed]);

  if (!authed) return <Login onLogin={login} error={error} busy={busy} />;

  const iso = status?.isolation;
  return (
    <div className="shell">
      <nav className="rail" aria-label="Main">
        <div className="brand"><span className="mark" aria-hidden="true" />AgentGate</div>
        <ul>
          {NAV.map(([k, label]) => (
            <li key={k}>
              <button className={view === k ? "on" : ""} aria-current={view === k ? "page" : undefined} onClick={() => setView(k)}>
                {label}
                {k === "approvals" && status?.pending > 0 && <span className="count">{status.pending}</span>}
              </button>
            </li>
          ))}
        </ul>
        <div className="rail-foot">
          {iso && (
            <div className={`iso ${iso.strength}`} title={iso.detail}>
              <strong>{iso.strength === "strong" ? "Strong isolation" : "Weak isolation"}</strong>
              <span>{iso.backend}</span>
            </div>
          )}
          {status && <p className="small muted">Workspace<br /><span className="mono wrap">{status.workspace}</span></p>}
          {status && <p className="small muted">Ledger head <Hash value={status.audit_head.row_hash} /></p>}
          <button className="link" onClick={logout}>Sign out</button>
        </div>
      </nav>
      <main className="main">
        <header className="runtime-header" aria-label="Runtime diagnostics">
          <div className={`iso ${diagnostics?.isolation?.strength ?? "weak"}`}
            title={diagnostics?.isolation?.detail ?? "Runtime diagnostics unavailable"}>
            <strong>{diagnostics?.isolation?.label ?? "Isolation status unavailable"}</strong>
          </div>
          <div className="runtime-item">
            <span className="small muted">Policy SHA-256</span>
            {diagnostics?.policy_sha256
              ? <code className="runtime-hash" title={diagnostics.policy_sha256}>{diagnostics.policy_sha256}</code>
              : <strong>Unavailable</strong>}
          </div>
          <div className={`runtime-item role-status ${diagnostics?.mongodb_append_only?.verified ? "verified" : "unverified"}`}>
            <span className="small muted">MongoDB audit role</span>
            <strong>{diagnostics?.mongodb_append_only?.verified
              ? "Append-only verified"
              : diagnostics?.mongodb_append_only?.status === "unverified" ? "Unverified" : "Verification unavailable"}</strong>
          </div>
        </header>
        {iso?.strength === "weak" && view === "approvals" && (
          <div className="banner warn">
            This machine has no kernel sandbox, so approved commands run with limited isolation. Run the backend under WSL2 or Linux with bubblewrap installed for strong isolation.
          </div>
        )}
        {view === "approvals" && <Approvals threshold={status?.threshold ?? 7} />}
        {view === "simulator" && <Simulator threshold={status?.threshold ?? 7} />}
        {view === "audit" && <AuditLog />}
        {view === "policy" && <PolicyView />}
      </main>
    </div>
  );
}
