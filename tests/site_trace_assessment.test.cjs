// Exercise the shipped renderer offline. Visual layout is checked separately.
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

function row(overrides = {}) {
  return {
    runtime: "External runtime", submitter: "Outside team", createdAt: "2026-12-11",
    traceCount: 1, spanCount: 1, findingCount: 0, critical: 0, high: 0,
    policyId: "traceproof-default-deny-v1", evidenceTier: "self_attested",
    mcpRequiredPass: 7, mcpRequiredCount: 7, mcpConformanceReady: true,
    result: "https://github.com/immu4989/dspy-security-bench/blob/main/submissions/trace/outside-runtime.json",
    assessment: {trace_finding_count: 0, trace_review_required: false, mcp: {
      status: "conformance_ready", coverage_complete: true, failed_check_count: 0,
      unobserved_check_count: 0, http_observation_count: 1, stdio_observation_count: 0,
      unknown_transport_observation_count: 0,
    }},
    ...overrides,
  };
}

function render(value) {
  context.renderTraceEvidence([value]);
  return node("#trace-evidence-results").innerHTML;
}

test("complete HTTP evidence has an explicit scoped assessment and admission boundary", () => {
  const html = render(row());
  assert.match(html, /<strong>HTTP-ready<\/strong>/);
  assert.match(html, /No trace findings observed/);
  assert.match(html, /7\/7 required checks passed; not an overall verdict/);
  assert.match(html, /Registry eligible · assessment separate/);
  assert.match(html, /not security approval/);
  assert.match(html, /not protocol certification or a safety guarantee/);
});

test("seven required passes cannot hide an adverse optional check", () => {
  const value = row();
  Object.assign(value.assessment.mcp, {status: "review_required", failed_check_count: 1});
  const html = render(value);
  assert.match(html, /<strong>Review required<\/strong>/);
  assert.match(html, /Not HTTP-ready/);
  assert.match(html, /Failed checks<\/dt><dd>1<\/dd>/);
  assert.match(html, /7\/7 required checks passed; not an overall verdict/);
  assert.doesNotMatch(html, /<strong>HTTP-ready<\/strong>|<strong>7\/7/);
});

test("incomplete coverage and unknown transports are visible without relying on color", () => {
  const value = row();
  Object.assign(value.assessment.mcp, {
    status: "review_required", coverage_complete: false, unobserved_check_count: 2,
    unknown_transport_observation_count: 3,
  });
  const html = render(value);
  assert.match(html, /<strong>Review required<\/strong>/);
  assert.match(html, /Declared coverage<\/dt><dd>Incomplete<\/dd>/);
  assert.match(html, /Unobserved checks<\/dt><dd>2<\/dd>/);
  assert.match(html, /Unclassified transports<\/dt><dd>3<\/dd>/);
  assert.match(html, /<dl class="trace-assessment-details" aria-label="MCP assessment details">/);
});

test("a missing MCP report is not assessed, not clean", () => {
  const value = row();
  value.assessment.mcp = null;
  const html = render(value);
  assert.match(html, /<strong>Not assessed<\/strong>/);
  assert.match(html, /MCP report not supplied/);
  assert.doesNotMatch(html, /required checks passed|<strong>HTTP-ready<\/strong>|Failed checks/);
});

test("STDIO-only evidence is never presented as HTTP-ready", () => {
  const value = row();
  Object.assign(value.assessment.mcp, {status: "not_applicable", http_observation_count: 0,
    stdio_observation_count: 1});
  value.mcpRequiredPass = 0;
  const html = render(value);
  assert.match(html, /<strong>Not HTTP-ready<\/strong>/);
  assert.match(html, /STDIO-only; HTTP probes not applicable/);
  assert.match(html, /HTTP \/ STDIO observations<\/dt><dd>0 \/ 1<\/dd>/);
  assert.doesNotMatch(html, /<strong>HTTP-ready<\/strong>/);
});

test("an included report with no observations remains incomplete and needs review", () => {
  const value = row();
  Object.assign(value.assessment.mcp, {status: "review_required", coverage_complete: false,
    unobserved_check_count: 9, http_observation_count: 0});
  const html = render(value);
  assert.match(html, /Review required/);
  assert.match(html, /Declared coverage<\/dt><dd>Incomplete<\/dd>/);
  assert.doesNotMatch(html, /Not assessed|STDIO-only/);
});

test("trace findings and MCP verdicts remain independent", () => {
  const value = row();
  Object.assign(value.assessment, {trace_finding_count: 2, trace_review_required: true});
  const html = render(value);
  assert.match(html, /Trace findings<\/span><strong>2<\/strong>/);
  assert.match(html, /Trace review required/);
  assert.match(html, /<strong>HTTP-ready<\/strong>/);
  assert.match(html, /Trace findings, not MCP verdicts/);
});

test("old or incomplete data cannot reconstruct a ready verdict from a seven-of-seven fraction", () => {
  const html = render(row({assessment: undefined}));
  assert.match(html, /Assessment unavailable/);
  assert.doesNotMatch(html, /<strong>HTTP-ready<\/strong>|required checks passed/);
});

test("contradictory or malformed status counts fail closed in the renderer", () => {
  for (const overrides of [{failed_check_count: 1}, {unknown_transport_observation_count: 1},
    {unobserved_check_count: "0"}, {coverage_complete: "true"}, {http_observation_count: 0},
    {status: "invented_status"}]) {
    const value = row();
    Object.assign(value.assessment.mcp, overrides);
    const html = render(value);
    assert.match(html, /Review required/);
    assert.doesNotMatch(html, /<strong>HTTP-ready<\/strong>/);
  }
});

test("submitted text, injected status strings and invalid counts never become active HTML", () => {
  const hostile = '<img src=x onerror="throw 1">';
  const value = row({runtime: hostile, submitter: hostile, policyId: hostile,
    createdAt: hostile, result: "javascript:alert(1)", critical: hostile, high: hostile});
  Object.assign(value.assessment.mcp, {status: hostile, failed_check_count: hostile});
  value.assessment.trace_finding_count = hostile;
  const html = render(value);
  assert.match(html, /&lt;img/);
  assert.match(html, /not recorded/);
  assert.doesNotMatch(html, /<img|javascript:|<strong>HTTP-ready<\/strong>/);
  assert.match(html, /href="https:\/\/github.com\/immu4989\/dspy-security-bench\/tree\/main\/submissions\/trace"/);
});

test("counts do not coerce false, null, infinity or strings into observations", () => {
  for (const value of [false, true, null, undefined, NaN, Infinity, -1, 0.5, "0"]) {
    assert.equal(context.traceAssessmentCount(value), "not recorded");
  }
  assert.equal(context.traceAssessmentCount(0), "0");
});

test("empty results restore the explicit empty state", () => {
  render(row());
  assert.equal(node("#trace-evidence-empty").hidden, true);
  context.renderTraceEvidence([]);
  assert.equal(node("#trace-evidence-results").innerHTML, "");
  assert.equal(node("#trace-evidence-empty").hidden, false);
});
