import { useState } from "react";

export default function Login({ onLogin, error, busy }) {
  const [value, setValue] = useState("");
  return (
    <main className="login">
      <form
        className="login-card"
        autoComplete="off"
        onSubmit={(e) => { e.preventDefault(); onLogin(value.trim()); setValue(""); }}
      >
        <h1>AgentGate</h1>
        <p className="lede">
          Every action your coding agent proposes is checked here first. Risky ones wait for you.
        </p>
        <label htmlFor="token">Admin token</label>
        <input
          id="token" type="password" value={value} autoFocus spellCheck="false"
          onChange={(e) => setValue(e.target.value)}
          placeholder="Printed by `npm run init` or the backend console"
        />
        {error && <p className="error" role="alert">{error}</p>}
        <button className="primary" disabled={busy || value.trim().length < 24}>
          {busy ? "Checking…" : "Open console"}
        </button>
        <p className="muted small">
          The token stays in this tab's memory only. It is never saved, so reloading signs you out.
          Never give this token to the agent.
        </p>
      </form>
    </main>
  );
}
