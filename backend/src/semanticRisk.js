import { isGrayZoneScore } from "./scorer.js";

const failClosed = (decision, detail) => {
  const reason = `semantic risk evaluation ${detail}; human approval required`;
  const decisionStage = decision.trace.findLast((entry) => entry.stage === "Decision");
  decision.decision = "REQUIRE_APPROVAL";
  decision.reasons.push(reason);
  if (decisionStage) {
    decisionStage.outcome = "require_approval";
    decisionStage.detail = `${decisionStage.detail ? `${decisionStage.detail}; ` : ""}${reason}`;
  }
  const riskStage = decision.trace.findLast((entry) => entry.stage === "Blast radius");
  if (riskStage && riskStage.outcome !== "skipped") {
    riskStage.detail = `${riskStage.detail ? `${riskStage.detail}; ` : ""}semantic evaluation: ${detail}`;
  }
  return decision;
};

function isGrayZone(decision, tool, min, max) {
  return ["run_command", "write_file"].includes(tool) &&
    decision.decision === "ALLOW" &&
    isGrayZoneScore(decision.risk?.max_score, min, max);
}

export async function applySemanticRisk(decision, {
  tool, endpoint, timeoutMs, grayZoneMin, grayZoneMax, fetchImpl = globalThis.fetch,
}) {
  if (!endpoint || !isGrayZone(decision, tool, grayZoneMin, grayZoneMax)) return decision;

  const context = tool === "run_command"
    ? { tool, command: decision.display.command }
    : { tool, path: decision.display.path, diff: decision.display.diff };
  try {
    const url = new URL(endpoint);
    if (!["http:", "https:"].includes(url.protocol)) throw new Error("unsupported endpoint protocol");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(context),
        signal: controller.signal,
        redirect: "error",
      });
      if (!response.ok) throw new Error(`endpoint returned HTTP ${response.status}`);
      const result = await response.json();
      if (!result || typeof result !== "object" || Array.isArray(result) ||
        Object.keys(result).length !== 1 ||
        !["ALLOW", "REQUIRE_APPROVAL"].includes(result.decision)) {
        throw new Error("endpoint returned an invalid response");
      }
      if (result.decision === "REQUIRE_APPROVAL") {
        return failClosed(decision, "requires human approval");
      }
      const riskStage = decision.trace.findLast((entry) => entry.stage === "Blast radius");
      if (riskStage && riskStage.outcome !== "skipped") {
        riskStage.detail = `${riskStage.detail ? `${riskStage.detail}; ` : ""}semantic evaluation: ALLOW`;
      }
      return decision;
    } finally {
      clearTimeout(timer);
    }
  } catch (error) {
    const detail = error?.name === "AbortError" ? "timed out" : "failed";
    return failClosed(decision, detail);
  }
}

