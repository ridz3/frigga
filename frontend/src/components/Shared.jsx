import { useState } from "react";

export const STAGES = ["Canonicalize", "Self-protection", "Static policy", "Blast radius", "Decision"];

const LABELS = {
  ALLOW: "allowed", ALLOWED: "allowed", EXECUTED: "executed", APPROVED_BY_HUMAN: "approved",
  REQUIRE_APPROVAL: "needs approval", PENDING_APPROVAL: "waiting for you",
  DENY: "denied", DENIED_BY_HUMAN: "denied by you", EXEC_FAILED: "failed to run",
  APPROVAL_VOID: "approval voided", EXPIRED: "expired", SERVER_START: "server started",
  SIM_ALLOW: "dry run: allowed", SIM_DENY: "dry run: denied", SIM_REQUIRE_APPROVAL: "dry run: needs approval",
  pending: "waiting", approved: "approved", denied: "denied", expired: "expired",
  executed: "executed", failed: "failed",
};

export function tone(d) {
  const k = String(d).toUpperCase();
  if (/(^|_)(DENY|DENIED|FAILED|VOID|DENIED_BY_HUMAN)/.test(k) || k === "EXEC_FAILED") return "bad";
  if (/(APPROVAL|PENDING)/.test(k) || k === "WAITING") return "warn";
  if (/(ALLOW|EXECUTED|APPROVED)/.test(k)) return "good";
  return "muted";
}

export const Badge = ({ value }) => (
  <span className={`badge ${tone(value)}`}>{LABELS[value] ?? value}</span>
);

export function Hash({ value, n = 10 }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1200); } catch { /* ignore */ }
  };
  return (
    <button className="hash" onClick={copy} title={`${value}\nClick to copy`}>
      {value.slice(0, n)}…{copied && <span className="copied"> copied</span>}
    </button>
  );
}

/** The five-stage pipeline. The stage that stopped the action is the one that lights up. */
export function TraceStrip({ trace = [], details = false }) {
  const by = {};
  for (const t of trace) (by[t.stage] ||= []).push(t);
  const outcome = (s) => {
    const items = by[s] || [];
    if (items.some((i) => i.outcome === "deny")) return "deny";
    if (items.some((i) => i.outcome === "approval" || i.outcome === "require_approval")) return "approval";
    if (items.some((i) => i.outcome === "allow")) return "pass";
    if (items.some((i) => i.outcome === "pass")) return "pass";
    return items.length ? items[0].outcome : "skipped";
  };
  return (
    <ol className="trace" aria-label="Pipeline stages">
      {STAGES.map((s) => {
        const o = outcome(s);
        const items = by[s] || [];
        return (
          <li key={s} className={`stage ${o}`}>
            <span className="node" aria-hidden="true" />
            <span className="stage-name">{s}</span>
            <span className="stage-out">{o === "approval" ? "needs approval" : o}</span>
            {details && items.map((item, i) => item.detail && (
              <span className="stage-detail" key={`${item.outcome}-${i}`}>{item.detail}</span>
            ))}
          </li>
        );
      })}
    </ol>
  );
}

const AXIS = {
  infrastructure_exposure: "Infrastructure exposure",
  data_destruction: "Data destruction",
  secret_leakage: "Secret leakage",
  supply_chain: "Supply chain",
};

export function RiskBars({ risk, threshold = 7 }) {
  const axes = risk?.axes || {};
  return (
    <div className="risk">
      {Object.keys(AXIS).map((k) => {
        const v = axes[k] ?? 0;
        const hot = v >= threshold;
        return (
          <div className="risk-row" key={k}>
            <span className="risk-label">{AXIS[k]}</span>
            <div className="bar" role="img" aria-label={`${AXIS[k]} ${v} out of 10`}>
              <div className={`fill ${hot ? "hot" : v >= 4 ? "mid" : ""}`} style={{ width: `${v * 10}%` }} />
              <div className="limit" style={{ left: `${threshold * 10}%` }} title={`approval threshold ${threshold}`} />
            </div>
            <span className="risk-num">{v}</span>
          </div>
        );
      })}
    </div>
  );
}

export function Findings({ risk }) {
  const f = risk?.findings || [];
  if (!f.length) return <p className="muted">No risk findings.</p>;
  return (
    <table className="table compact">
      <thead><tr><th>Score</th><th>Finding</th><th>Where</th></tr></thead>
      <tbody>
        {f.map((x, i) => (
          <tr key={i}>
            <td><span className={`score ${x.score >= 7 ? "hot" : ""}`}>{x.score}</span></td>
            <td>{x.detail}<div className="muted small">{AXIS[x.axis]} · {x.rule}</div></td>
            <td className="mono small">{x.line ? `line ${x.line}` : ""}{x.snippet && <div className="snippet">{x.snippet}</div>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function DiffView({ diff }) {
  if (!diff) return <p className="muted">No changes to show.</p>;
  return (
    <pre className="diff" tabIndex={0}>
      {diff.split("\n").map((l, i) => (
        <span key={i} className={l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : l.startsWith("@@") ? "hunk" : ""}>
          {l + "\n"}
        </span>
      ))}
    </pre>
  );
}

export function ActionPreview({ tool, display }) {
  if (tool === "run_command") {
    return (
      <div className="stack">
        <pre className="cmd" tabIndex={0}>{display.command}</pre>
        <p className="muted small">
          Runs without a shell, in the workspace root. Network {display.network ? "access is enabled for this command" : "is not needed"}.
        </p>
      </div>
    );
  }
  if (tool === "write_file") {
    return (
      <div className="stack">
        <p><span className="mono">{display.path}</span> <span className="muted small">
          {display.new_file ? "new file" : "replaces existing file"} · {display.bytes} bytes</span></p>
        <DiffView diff={display.diff} />
      </div>
    );
  }
  return <p><span className="mono">{display.path}</span> <span className="muted small">read-only, output is secret-redacted</span></p>;
}
