import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { isGrayZoneScore } from "../src/scorer.js";
import { applySemanticRisk } from "../src/semanticRisk.js";

const makeDecision = (max_score, overrides = {}) => ({
  decision: "ALLOW",
  reasons: [],
  risk: { max_score },
  display: {
    command: "node --version",
    path: "src/example.js",
    diff: "+console.log('safe')",
    internal: "must not be sent",
  },
  trace: [
    { stage: "Blast radius", outcome: "pass", detail: "risk details" },
    { stage: "Decision", outcome: "allow", detail: "all stages passed" },
  ],
  ...overrides,
});

const settings = {
  tool: "run_command",
  endpoint: "http://127.0.0.1:1234/evaluate",
  timeoutMs: 100,
  grayZoneMin: 4,
  grayZoneMax: 6,
};

const jsonResponse = (body, ok = true) => ({
  ok,
  status: ok ? 200 : 503,
  json: async () => body,
});

describe("optional semantic risk evaluation", () => {
  it("uses an inclusive gray-zone score range and rejects invalid bounds", () => {
    assert.equal(isGrayZoneScore(4, 4, 6), true);
    assert.equal(isGrayZoneScore(6, 4, 6), true);
    assert.equal(isGrayZoneScore(3, 4, 6), false);
    assert.equal(isGrayZoneScore(7, 4, 6), false);
    assert.equal(isGrayZoneScore(5.5, 4, 6), false);
    assert.equal(isGrayZoneScore(5, 6, 4), false);
  });

  it("keeps the deterministic result and makes no request when disabled", async () => {
    const decision = makeDecision(5);
    const result = await applySemanticRisk(decision, {
      ...settings, endpoint: "", fetchImpl: () => assert.fail("must not call fetch"),
    });
    assert.equal(result, decision);
    assert.equal(result.decision, "ALLOW");
  });

  it("only evaluates allowed commands and writes at both gray-zone boundaries", async () => {
    const seen = [];
    const fetchImpl = async (_url, options) => {
      seen.push(JSON.parse(options.body));
      return jsonResponse({ decision: "ALLOW" });
    };

    for (const score of [4, 6]) {
      await applySemanticRisk(makeDecision(score), { ...settings, fetchImpl });
    }
    for (const score of [3, 7]) {
      await applySemanticRisk(makeDecision(score), { ...settings, fetchImpl });
    }
    await applySemanticRisk(makeDecision(5), { ...settings, tool: "read_file", fetchImpl });
    await applySemanticRisk(makeDecision(5, { decision: "REQUIRE_APPROVAL" }), { ...settings, fetchImpl });
    await applySemanticRisk(makeDecision(5, { decision: "DENY" }), { ...settings, fetchImpl });

    assert.equal(seen.length, 2);
    assert.deepEqual(seen[0], { tool: "run_command", command: "node --version" });
  });

  it("sends only redacted write display context, never internal decision data", async () => {
    let payload;
    const decision = makeDecision(5);
    const result = await applySemanticRisk(decision, {
      ...settings,
      tool: "write_file",
      fetchImpl: async (_url, options) => {
        assert.equal(options.redirect, "error");
        payload = JSON.parse(options.body);
        return jsonResponse({ decision: "ALLOW" });
      },
    });
    assert.equal(result.decision, "ALLOW");
    assert.deepEqual(payload, { tool: "write_file", path: "src/example.js", diff: "+console.log('safe')" });
  });

  it("keeps evaluator configuration out of frontend source", () => {
    const root = fileURLToPath(new URL("../../frontend/src/", import.meta.url));
    const visit = (directory) => {
      for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
        const file = path.join(directory, entry.name);
        if (entry.isDirectory()) visit(file);
        else if (/\.(js|jsx|ts|tsx)$/.test(entry.name)) {
          assert.doesNotMatch(fs.readFileSync(file, "utf8"), /AGENTGATE_SEMANTIC_RISK_URL|SEMANTIC_RISK_ENDPOINT/);
        }
      }
    };
    visit(root);
  });

  it("allows a valid evaluator ALLOW result and escalates an approval result", async () => {
    const allowed = await applySemanticRisk(makeDecision(5), {
      ...settings, fetchImpl: async () => jsonResponse({ decision: "ALLOW" }),
    });
    assert.equal(allowed.decision, "ALLOW");

    const approval = await applySemanticRisk(makeDecision(5), {
      ...settings, fetchImpl: async () => jsonResponse({ decision: "REQUIRE_APPROVAL" }),
    });
    assert.equal(approval.decision, "REQUIRE_APPROVAL");
    assert.match(approval.reasons[0], /semantic risk evaluation/);
    assert.equal(approval.trace.at(-1).outcome, "require_approval");
  });

  it("fails closed on timeout, transport errors, HTTP errors, malformed JSON, and invalid results", async () => {
    const failures = [
      async () => { const error = new Error("timeout"); error.name = "AbortError"; throw error; },
      async () => { throw new Error("offline"); },
      async () => jsonResponse({}, false),
      async () => ({ ok: true, json: async () => { throw new SyntaxError("bad json"); } }),
      async () => jsonResponse({ decision: "ALLOW", score: 0 }),
      async () => jsonResponse({ decision: "DENY" }),
    ];

    for (const fetchImpl of failures) {
      const result = await applySemanticRisk(makeDecision(5), { ...settings, fetchImpl });
      assert.equal(result.decision, "REQUIRE_APPROVAL");
      assert.ok(result.reasons.some((reason) => /human approval required/.test(reason)));
      assert.equal(result.plan, undefined);
    }
  });

  it("aborts a stalled request at the configured timeout", async () => {
    const result = await applySemanticRisk(makeDecision(5), {
      ...settings,
      timeoutMs: 10,
      fetchImpl: (_url, { signal }) => new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => {
          const error = new Error("aborted");
          error.name = "AbortError";
          reject(error);
        }, { once: true });
      }),
    });
    assert.equal(result.decision, "REQUIRE_APPROVAL");
    assert.match(result.reasons[0], /timed out/);
  });

  it("keeps the timeout active while reading the evaluator response", async () => {
    const result = await applySemanticRisk(makeDecision(5), {
      ...settings,
      timeoutMs: 10,
      fetchImpl: async (_url, { signal }) => ({
        ok: true,
        json: () => new Promise((_resolve, reject) => {
          signal.addEventListener("abort", () => {
            const error = new Error("aborted");
            error.name = "AbortError";
            reject(error);
          }, { once: true });
        }),
      }),
    });
    assert.equal(result.decision, "REQUIRE_APPROVAL");
    assert.match(result.reasons[0], /timed out/);
  });

  it("rejects malformed or non-HTTP endpoints fail-closed", async () => {
    for (const endpoint of ["not a url", "file:///tmp/model"]) {
      const result = await applySemanticRisk(makeDecision(5), {
        ...settings, endpoint, fetchImpl: () => assert.fail("must not call fetch"),
      });
      assert.equal(result.decision, "REQUIRE_APPROVAL");
    }
  });
});
