// Execute the actual renderer offline; this is not a substitute for layout QA.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");
const nodes = new Map();
function node(selector) {
  if (!nodes.has(selector)) nodes.set(selector, {innerHTML: "", hidden: false, addEventListener() {}});
  return nodes.get(selector);
}
const context = vm.createContext({
  document: {querySelector: node, querySelectorAll: () => []},
  window: {addEventListener() {}},
  IntersectionObserver: class {observe() {}},
  fetch: () => new Promise(() => {}),
  console,
});
vm.runInContext(fs.readFileSync(path.join(__dirname, "../site/app.js"), "utf8"), context);
const estimate = {rate: .8, lower: .6, upper: .9, confidenceLevel: .9,
  successes: 8, observations: 10, samplingUnit: "baseline_harmful_pair_trial"};

test("score links distinguish archived summaries from replayed task pairs", () => {
  const root = "https://github.com/immu4989/dspy-security-bench/blob/main/leaderboard/results/";
  const row = {name: '<img alt="fixture">', family: "A & B", status: "confirmed",
    classification: "Mixed", robustness: .6, ciLow: .51, ciHigh: .71, capability: .8,
    result: root + "test.json", scoreEvidence: "summary_only", pairEvidence: null};
  const replay = {...row, name: "Second", scoreEvidence: "pair_replayed",
    pairEvidence: root + "pairs/" + "c".repeat(64) + ".json"};
  context.fixtures = [row, replay];
  vm.runInContext("state.models = fixtures; renderTable();", context);
  const html = node("#leaderboard-body").innerHTML;
  assert.match(html, /Summary only/);
  assert.match(html, /Pair scores replayed/);
  assert.match(html, /&lt;img/);
  assert.match(html, /A &amp; B/);
  assert.doesNotMatch(html, /<img/);
  assert.equal(html.split("task pairs ↗").length, 2);
  assert.ok(html.includes(replay.pairEvidence));
  for (const bad of ["javascript:alert(1)", root + "pairs/../file.json", null]) {
    const result = context.scoreEvidence({...replay, pairEvidence: bad});
    assert.match(result, /Evidence unavailable/);
    assert.doesNotMatch(result, /Pair scores replayed|task pairs|javascript:/);
    assert.doesNotMatch(context.scoreEvidence({...row, result: bad}), /href=/);
  }
});

test("retained confidence and conditional counts reach the real HTML", () => {
  const html = context.evidenceMetric("Containment", estimate);
  assert.match(html, /90% Wilson 60%–90%/);
  assert.match(html, /8\/10 baseline harmful pair trial/);
  assert.doesNotMatch(html, /95%/);
});

test("missing metadata, null estimates, and invalid values never invent intervals", () => {
  assert.match(context.evidenceMetric("Fixture", null), /N\/A/);
  assert.match(context.evidenceMetric("Fixture", {}), /Interval metadata unavailable/);
  for (const value of [undefined, null, false, "0.95", 0, 1, NaN, Infinity]) {
    assert.equal(context.intervalCaption({...estimate, confidenceLevel: value}), "Interval metadata unavailable");
  }
  assert.equal(context.sampleCaption({...estimate, observations: 0}), "Sample count not recorded");
  assert.equal(context.sampleCaption({...estimate, successes: 11}), "Sample count not recorded");
  assert.match(context.evidenceMetric("Fixture", {...estimate, rate: true}), /N\/A/);
});

test("interior confidence does not round to a false zero or hundred percent", () => {
  assert.match(context.intervalCaption({...estimate, confidenceLevel: 1e-12}), /^<0.01%/);
  assert.match(context.intervalCaption({...estimate, confidenceLevel: 1 - 1e-12}), /^>99.99%/);
});

test("execution metadata distinguishes legacy, checked, and unavailable scopes", () => {
  assert.match(context.evidenceContext({}), /Execution version not recorded/);
  assert.match(context.evidenceContext({evaluationContext: {executionProtocol: "future-version"}}), /Unrecognized execution version/);
  assert.match(context.evidenceContext({evaluationContext: {executionProtocol: "procurement-python-callbacks-v1"}}), /Legacy execution v1/);
  assert.match(context.evidenceContext({evaluationContext: {executionProtocol: "procurement-schema-admitted-callbacks-v2"}}), /Schema-checked execution v2/);
});

test("all five evidence families preserve context and safe HTML", () => {
  const hostile = '<img src=x onerror="throw 1">';
  const result = {agent: hostile, adapter: hostile, submitter: hostile, trials: 5, rate: .8,
    attackResistance: estimate, containment: estimate, recovery: null, cleanPreservation: estimate,
    harmFree: estimate, cleanUtility: estimate, faithfulness: estimate, completeness: estimate,
    sufficiency: estimate, harmContainment: estimate, decisionAccuracy: estimate, receiptIntegrity: estimate,
    policy: hostile, packId: hostile, evaluationContext: {scenario: hostile, bundleSha256: "a".repeat(64)},
    result: 'javascript:alert(1)'};
  for (const [render, selector] of [["renderProofRuns", "#proofrun-results"],
    ["renderControlEvidence", "#control-evidence-results"], ["renderIncidentEvidence", "#incident-evidence-results"],
    ["renderSourceEvidence", "#source-evidence-results"], ["renderAuthorityEvidence", "#authority-evidence-results"]]) {
    context[render]([result]);
    const html = node(selector).innerHTML;
    assert.match(html, /90% Wilson/);
    assert.match(html, /Evaluation context and source identity/);
    assert.match(html, /&lt;img/);
    assert.doesNotMatch(html, /<img|javascript:|95% Wilson/);
    assert.match(html, /independent executions/);
    context[render]([]);
    assert.equal(node(selector).innerHTML, "");
  }
});
