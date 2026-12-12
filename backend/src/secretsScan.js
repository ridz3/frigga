// Secret detection and redaction (patterns + entropy). Never stores matched values.
const PATTERNS = [
  ["aws_access_key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/dg],
  ["private_key", /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/dg],
  ["github_token", /\bgh[pousr]_[A-Za-z0-9]{36,}\b/dg],
  ["github_pat", /\bgithub_pat_[A-Za-z0-9_]{50,}\b/dg],
  ["slack_token", /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/dg],
  ["api_key_sk", /\bsk-[A-Za-z0-9_-]{20,}\b/dg],
  ["google_api_key", /\bAIza[0-9A-Za-z_-]{35}\b/dg],
  ["jwt", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/dg],
  ["generic_assignment",
    /\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*["']([^"'\s]{8,})["']/dgi],
];
const PLACEHOLDER = /^(<.*>|\$\{.*\}|\{\{.*\}\}|x{3,}|\*{3,}|your[_-].*|example.*|changeme|placeholder|dummy|redacted.*|%.*%)$/i;
const ENTROPY_CANDIDATE = /["']([A-Za-z0-9+/=_-]{24,})["']/dg;

function entropy(value) {
  const counts = new Map();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) h -= (c / value.length) * Math.log2(c / value.length);
  return h;
}
const lineOf = (text, idx) => text.slice(0, idx).split("\n").length;

export function scan(text) {
  const hits = [];
  for (const [kind, rx] of PATTERNS) {
    for (const m of text.matchAll(new RegExp(rx.source, rx.flags))) {
      if (kind === "generic_assignment") {
        if (PLACEHOLDER.test(m[2])) continue;
        const [start, end] = m.indices[2];
        hits.push({ kind, line: lineOf(text, start), start, end });
      } else {
        hits.push({ kind, line: lineOf(text, m.index), start: m.index, end: m.index + m[0].length });
      }
    }
  }
  for (const m of text.matchAll(new RegExp(ENTROPY_CANDIDATE.source, ENTROPY_CANDIDATE.flags))) {
    const v = m[1];
    const [start, end] = m.indices[1];
    if (entropy(v) >= 4.2 && /\d/.test(v) && /[A-Za-z]/.test(v) && !hits.some((h) => h.start <= start && start < h.end)) {
      hits.push({ kind: "high_entropy_string", line: lineOf(text, start), start, end });
    }
  }
  return hits.sort((a, b) => a.start - b.start);
}

export const summarize = (hits) => [...new Set(hits.map((h) => `${h.kind} (line ${h.line})`))].sort().join(", ");

/** Replace every detected secret with a marker. Safe to show or log. */
export function redact(text) {
  if (!text) return text;
  const spans = [];
  for (const h of scan(text)) {
    const last = spans[spans.length - 1];
    if (last && h.start < last.end) last.end = Math.max(last.end, h.end);
    else spans.push({ start: h.start, end: h.end, kind: h.kind });
  }
  for (const s of spans.reverse()) text = text.slice(0, s.start) + `[REDACTED:${s.kind}]` + text.slice(s.end);
  return text;
}
