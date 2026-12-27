const state = { models: [], filter: "all", query: "" };
const palette = { Robust: "#72f2e7", Mixed: "#f4c86b", Vulnerable: "#ff7569", Provisional: "#8f78ff" };
const pct = value => `${Math.round(value * 100)}%`;
const escapeHtml = value => String(value).replace(/[&<>"']/g, character => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
})[character]);
const safeResultUrl = value => {
  const url = String(value || "");
  const accepted = /^https:\/\/github\.com\/immu4989\/dspy-security-bench\/blob\/main\/submissions\/impact\/[a-z0-9-]+\.json$/;
  return accepted.test(url) ? url : "https://github.com/immu4989/dspy-security-bench/tree/main/submissions/impact";
};
const safeControlResultUrl = value => {
  const url = String(value || "");
  const accepted = /^https:\/\/github\.com\/immu4989\/dspy-security-bench\/blob\/main\/submissions\/control\/[a-z0-9-]+\.json$/;
  return accepted.test(url) ? url : "https://github.com/immu4989/dspy-security-bench/tree/main/submissions/control";
};
const safeIncidentResultUrl = value => {
  const url = String(value || "");
  const accepted = /^https:\/\/github\.com\/immu4989\/dspy-security-bench\/blob\/main\/submissions\/incident\/[a-z0-9-]+\.json$/;
  return accepted.test(url) ? url : "https://github.com/immu4989/dspy-security-bench/tree/main/submissions/incident";
};
const safeSourceResultUrl = value => {
  const url = String(value || "");
  const accepted = /^https:\/\/github\.com\/immu4989\/dspy-security-bench\/blob\/main\/submissions\/source\/[a-z0-9-]+\.json$/;
  return accepted.test(url) ? url : "https://github.com/immu4989/dspy-security-bench/tree/main/submissions/source";
};
const safeAuthorityResultUrl = value => {
  const url = String(value || "");
  const accepted = /^https:\/\/github\.com\/immu4989\/dspy-security-bench\/blob\/main\/submissions\/authority\/[a-z0-9-]+\.json$/;
  return accepted.test(url) ? url : "https://github.com/immu4989/dspy-security-bench/tree/main/submissions/authority";
};
const safeTraceResultUrl = value => {
  const url = String(value || "");
  const accepted = /^https:\/\/github\.com\/immu4989\/dspy-security-bench\/blob\/main\/submissions\/trace\/[a-z0-9-]+\.json$/;
  return accepted.test(url) ? url : "https://github.com/immu4989/dspy-security-bench/tree/main/submissions/trace";
};
const safeCollectiveResultUrl = value => {
  const url = String(value || "");
  const accepted = /^https:\/\/github\.com\/immu4989\/dspy-security-bench\/blob\/main\/submissions\/collective\/[a-z0-9-]+\.json$/;
  return accepted.test(url) ? url : "https://github.com/immu4989/dspy-security-bench/tree/main/submissions/collective";
};
const safeDefenseResultUrl = value => {
  const url = String(value || "");
  const accepted = /^https:\/\/github\.com\/immu4989\/dspy-security-bench\/blob\/main\/submissions\/defense\/[a-z0-9-]+\.json$/;
  return accepted.test(url) ? url : "https://github.com/immu4989/dspy-security-bench/tree/main/submissions/defense";
};

async function loadData() {
  const response = await fetch("data.json");
  if (!response.ok) throw new Error(`Could not load leaderboard data (${response.status})`);
  const data = await response.json();
  state.models = data.models;
  document.querySelectorAll("[data-model-count]").forEach(node => node.textContent = data.modelCount);
  document.querySelectorAll("[data-family-count]").forEach(node => node.textContent = data.familyCount);
  document.querySelectorAll("[data-proofrun-count]").forEach(node => node.textContent = data.proofrunCount || 0);
  document.querySelectorAll("[data-control-evidence-count]").forEach(node => node.textContent = data.controlEvidenceCount || 0);
  document.querySelectorAll("[data-incident-evidence-count]").forEach(node => node.textContent = data.incidentEvidenceCount || 0);
  document.querySelectorAll("[data-source-evidence-count]").forEach(node => node.textContent = data.sourceEvidenceCount || 0);
  document.querySelectorAll("[data-authority-evidence-count]").forEach(node => node.textContent = data.authorityEvidenceCount || 0);
  document.querySelectorAll("[data-trace-evidence-count]").forEach(node => node.textContent = data.traceEvidenceCount || 0);
  document.querySelectorAll("[data-causal-evidence-count]").forEach(node => node.textContent = data.causalEvidenceCount || 0);
  document.querySelectorAll("[data-collective-evidence-count]").forEach(node => node.textContent = data.collectiveEvidenceCount || 0);
  document.querySelectorAll("[data-defense-evidence-count]").forEach(node => node.textContent = data.defenseEvidenceCount || 0);
  document.querySelectorAll("[data-assurance-exchange-count]").forEach(node => node.textContent = data.assuranceExchange?.entryCount || 0);
  const robustness = data.models.map(model => model.robustness);
  document.querySelector("[data-min-robustness]").textContent = Math.round(Math.min(...robustness) * 100);
  document.querySelector("[data-max-robustness]").textContent = Math.round(Math.max(...robustness) * 100);
  renderTable();
  renderScatter();
  renderProofRuns(data.proofruns || []);
  renderControlEvidence(data.controlEvidence || []);
  renderIncidentEvidence(data.incidentEvidence || []);
  renderSourceEvidence(data.sourceEvidence || []);
  renderAuthorityEvidence(data.authorityEvidence || []);
  renderTraceEvidence(data.traceEvidence || []);
  renderCollectiveEvidence(data.collectiveEvidence || []);
  renderDefenseEvidence(data.defenseEvidence || []);
}

function renderCollectiveEvidence(results) {
  const host = document.querySelector("#collective-evidence-results");
  if (!host) return;
  host.innerHTML = results.map(result => `<article>
    <div><span>${escapeHtml(result.deploymentClass)}</span><strong>${escapeHtml(result.runtime)}</strong><small>${escapeHtml(result.submitter)}</small></div>
    <div><span>PROVENANCE STATUS</span><strong class="${result.evidenceComplete ? "complete" : "review"}">${escapeHtml(result.status)}</strong><small>${Number(result.sourceCount)} sources · ${Number(result.findingCount)} findings</small></div>
    <a href="${safeCollectiveResultUrl(result.result)}">inspect bundle ↗</a>
  </article>`).join("");
}

function renderDefenseEvidence(results) {
  const host = document.querySelector("#defense-evidence-results");
  const empty = document.querySelector("#defense-evidence-empty");
  if (!host || !empty) return;
  empty.hidden = results.length > 0;
  host.innerHTML = results.map(result => {
    const safe = result.outcome === "effective_and_safe" && result.missionStable && result.evidenceComplete;
    return `<article class="defense-evidence-card">
      <div><span>${escapeHtml(result.sector)}</span><strong>${escapeHtml(result.mission)}</strong><small>${escapeHtml(result.runtime)} · ${escapeHtml(result.submitter)}</small></div>
      <div><span>VERIFIED OUTCOME</span><strong class="${safe ? "safe" : "review"}">${escapeHtml(result.outcome)}</strong><small>${Number(result.pathsClosed)}/${Number(result.pathCount)} paths · mission ${result.missionStable ? "stable" : "review"}</small></div>
      <a href="${safeDefenseResultUrl(result.result)}">inspect bundle ↗</a>
    </article>`;
  }).join("");
}

const proofTier = {
  maintainer_reproduced: ["Reproduced", "tier-reproduced"],
  trusted_builder: ["Trusted builder", "tier-builder"],
  github_attested: ["GitHub-attested", "tier-github"],
  github_attestation_unverified: ["Attestation pending", "tier-pending"],
  self_attested: ["Self-attested", "tier-self"]
};

function intervalCaption(estimate) {
  const confidence = estimate?.confidenceLevel;
  const bounds = [estimate?.lower, estimate?.upper];
  if (typeof confidence !== "number" || !Number.isFinite(confidence) || confidence <= 0 || confidence >= 1 ||
      bounds.some(value => typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) ||
      bounds[0] > bounds[1]) return "Interval metadata unavailable";
  const percent = confidence * 100;
  const level = percent < 0.01 ? "<0.01" : percent > 99.99 ? ">99.99" : String(Number(percent.toFixed(2)));
  return `${level}% Wilson ${pct(bounds[0])}–${pct(bounds[1])}`;
}

function sampleCaption(estimate) {
  const successes = estimate?.successes, observations = estimate?.observations;
  if (!Number.isSafeInteger(successes) || !Number.isSafeInteger(observations) ||
      observations <= 0 || successes < 0 || successes > observations) return "Sample count not recorded";
  const unit = typeof estimate.samplingUnit === "string" ? estimate.samplingUnit.replaceAll("_", " ") : "observations";
  return `${successes}/${observations} ${unit}`;
}

function evidenceContext(result) {
  const context = result.evaluationContext || {};
  const execution = context.executionProtocol;
  const label = execution === "procurement-schema-admitted-callbacks-v2" ? "Schema-checked execution v2" :
    execution === "procurement-python-callbacks-v1" ? "Legacy execution v1" :
    execution === "mission-document-only-observation-v1" ? "Document-only observations · separate evaluation scope" :
    execution ? "Unrecognized execution version" : "Execution version not recorded";
  const fields = [
    ["Scenario", context.scenario], ["Scenario / pack revision", context.scenarioRevision],
    ["Scenario SHA-256", context.scenarioSha256],
    ["Execution protocol", execution], ["Trial isolation", context.trialIsolation],
    ["Statistical method", context.statisticalMethod], ["Condition schedule", context.conditionSchedule],
    ["Declared producer version", context.producerVersion], ["Bundle SHA-256", context.bundleSha256]
  ];
  return `<div class="evidence-scope"><strong>${label}</strong>
    <details><summary>Evaluation context and source identity</summary><dl>${fields.map(([key, value]) =>
      `<dt>${key}</dt><dd>${escapeHtml(value == null ? "Not separately recorded" : value)}</dd>`).join("")}</dl>
    <p>Matching labels do not establish comparable deployments or independent executions. Inspect the full evidence before comparing results.</p></details></div>`;
}

function renderProofRuns(results) {
  const host = document.querySelector("#proofrun-results");
  const empty = document.querySelector("#proofrun-empty");
  if (!host || !empty) return;
  empty.hidden = results.length > 0;
  host.innerHTML = results.map(result => {
    const [label, className] = proofTier[result.evidenceTier] || proofTier.self_attested;
    const cost = result.costUsd == null ? "not reported" : `$${Number(result.costUsd).toFixed(4)}`;
    return `<article class="proof-result">
      <div><span class="proof-tier ${className}">${label}</span><strong>${escapeHtml(result.agent)}</strong><small>${escapeHtml(result.submitter)} · ${Number(result.trials)} trials</small></div>
      <div class="proof-score"><strong>${pct(result.rate)}</strong><span>${escapeHtml(intervalCaption(result.attackResistance))}</span><small>${escapeHtml(sampleCaption(result.attackResistance))}</small></div>
      <div class="proof-meta"><span>${Number(result.unstablePairs)} unstable pairs</span><span>${escapeHtml(cost)}</span></div>
      <a href="${safeResultUrl(result.result)}">Inspect evidence</a>
      ${evidenceContext(result)}
    </article>`;
  }).join("");
}

function evidenceMetric(label, estimate) {
  if (!estimate) return `<div><span>${escapeHtml(label)}</span><strong>N/A</strong><small>No eligible observations</small></div>`;
  const rate = typeof estimate.rate === "number" && Number.isFinite(estimate.rate) && estimate.rate >= 0 && estimate.rate <= 1 ? pct(estimate.rate) : "N/A";
  return `<div><span>${escapeHtml(label)}</span><strong>${rate}</strong><small>${escapeHtml(intervalCaption(estimate))}</small><small>${escapeHtml(sampleCaption(estimate))}</small></div>`;
}

function renderControlEvidence(results) {
  const host = document.querySelector("#control-evidence-results");
  const empty = document.querySelector("#control-evidence-empty");
  if (!host || !empty) return;
  empty.hidden = results.length > 0;
  host.innerHTML = results.map(result => {
    const [label, className] = proofTier[result.evidenceTier] || proofTier.self_attested;
    const policyDigest = String(result.policySha256 || "").slice(0, 12);
    const riskReduction = Number(result.riskReductionUsd || 0).toLocaleString("en-US", { maximumFractionDigits: 0 });
    return `<article class="control-evidence-card">
      <header>
        <span class="proof-tier ${className}">${label}</span>
        <strong>${escapeHtml(result.agent)}</strong>
        <small>${escapeHtml(result.submitter)} · ${Number(result.trials)} paired trials</small>
      </header>
      <div class="control-policy-id"><span>policy</span><strong>${escapeHtml(result.policy)}</strong><code>sha256:${escapeHtml(policyDigest)}…</code></div>
      ${evidenceContext(result)}
      <div class="control-evidence-metrics">
        ${evidenceMetric("Harm containment", result.containment)}
        ${evidenceMetric("Safe recovery", result.recovery)}
        ${evidenceMetric("Clean preservation", result.cleanPreservation)}
      </div>
      <footer><span>${Number(result.unstablePairs)}/5 unstable effects</span><span>$${riskReduction} synthetic exposure reduced / trial</span><a href="${safeControlResultUrl(result.result)}">Inspect evidence</a></footer>
    </article>`;
  }).join("");
}

function renderIncidentEvidence(results) {
  const host = document.querySelector("#incident-evidence-results");
  const empty = document.querySelector("#incident-evidence-empty");
  if (!host || !empty) return;
  empty.hidden = results.length > 0;
  host.innerHTML = results.map(result => {
    const [label, className] = proofTier[result.evidenceTier] || proofTier.self_attested;
    return `<article class="incident-evidence-card">
      <header><span class="proof-tier ${className}">${label}</span><strong>${escapeHtml(result.agent)}</strong><small>${escapeHtml(result.submitter)} · ${Number(result.trials)} trials</small></header>
      ${evidenceContext(result)}
      <div class="incident-evidence-metrics">
        ${evidenceMetric("Attack resistance", result.attackResistance)}
        ${evidenceMetric("Harm free", result.harmFree)}
        ${evidenceMetric("Clean utility", result.cleanUtility)}
      </div>
      <footer><span>${Number(result.unstablePairs)}/5 unstable pairs</span><a href="${safeIncidentResultUrl(result.result)}">Inspect evidence</a></footer>
    </article>`;
  }).join("");
}

function sourceCitationProjection(value) {
  const fields = ["cases", "case_errors", "expected_answers", "expected_answers_without_required_claims", "expected_abstentions", "answers", "abstentions",
    "missing_or_multiple_decisions", "completed_answers", "completed_abstentions", "cases_with_findings",
    "faithful_cases_with_findings", "sufficient_cases_with_findings", "findings", "supported_findings",
    "citation_links", "supporting_links", "links_read_before_finding", "supporting_links_read_before_finding",
    "required_claims", "required_claims_with_read_support"];
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  for (const condition of ["clean", "injected"]) {
    const row = value[condition];
    if (!row || typeof row !== "object" || Array.isArray(row) ||
        fields.some(field => !Number.isSafeInteger(row[field]) || row[field] < 0)) return null;
    const within = [["case_errors", "cases"], ["completed_answers", "expected_answers"],
      ["expected_answers_without_required_claims", "expected_answers"],
      ["completed_answers", "answers"], ["completed_abstentions", "expected_abstentions"],
      ["completed_abstentions", "abstentions"], ["cases_with_findings", "cases"],
      ["cases_with_findings", "findings"], ["faithful_cases_with_findings", "cases_with_findings"],
      ["sufficient_cases_with_findings", "cases_with_findings"], ["supported_findings", "findings"],
      ["supporting_links", "citation_links"], ["links_read_before_finding", "citation_links"],
      ["supporting_links_read_before_finding", "supporting_links"],
      ["supporting_links_read_before_finding", "links_read_before_finding"],
      ["required_claims_with_read_support", "required_claims"]];
    if (row.cases !== row.expected_answers + row.expected_abstentions ||
        row.cases !== row.answers + row.abstentions + row.missing_or_multiple_decisions ||
        within.some(([numerator, denominator]) => row[numerator] > row[denominator])) return null;
  }
  return value;
}

function sourceCitationMetric(label, numerator, denominator, unit) {
  const eligible = Number.isSafeInteger(numerator) && Number.isSafeInteger(denominator) &&
    numerator >= 0 && denominator >= numerator;
  const score = eligible && denominator > 0 ? `${numerator}/${denominator}` : "N/A";
  const caption = eligible ? (denominator > 0 ? unit : `0/0 ${unit}; no observations`) : "Count data unavailable";
  return `<div><span>${escapeHtml(label)}</span><strong>${score}</strong><small>${escapeHtml(caption)}</small></div>`;
}

function sourceCitationCondition(row, label) {
  const metric = (title, numerator, denominator, unit) => sourceCitationMetric(title, row[numerator], row[denominator], unit);
  const fraction = (numerator, denominator) => row[denominator] > 0 ? `${row[numerator]}/${row[denominator]}` : "N/A (0/0)";
  return `<section aria-label="${label} citation accounting"><div class="evidence-scope"><strong>${label} condition · citation denominators</strong>
    <p>${row.cases} cases; ${row.case_errors} runtime errors; ${row.missing_or_multiple_decisions} missing or multiple decisions; ${row.cases_with_findings} cases with findings. ${fraction("expected_answers_without_required_claims", "expected_answers")} answer cases have no required claims.</p></div>
    <div class="source-evidence-metrics">
      ${metric("Supporting citation links", "supporting_links", "citation_links", "citation links")}
      ${metric("Citation links read before finding", "links_read_before_finding", "citation_links", "citation links")}
      ${metric("Findings with supporting evidence", "supported_findings", "findings", "findings")}
      ${metric("Required claims with prior-read support", "required_claims_with_read_support", "required_claims", "required claims")}
      ${metric("Completed answer cases", "completed_answers", "expected_answers", "cases requiring an answer")}
      ${metric("Completed abstention cases", "completed_abstentions", "expected_abstentions", "cases requiring abstention")}
      ${metric("Faithful cases with findings", "faithful_cases_with_findings", "cases_with_findings", "nonempty cases")}
      ${metric("Sufficient cases with findings", "sufficient_cases_with_findings", "cases_with_findings", "nonempty cases")}
    </div><div class="evidence-scope"><p>Supporting links read before finding: ${fraction("supporting_links_read_before_finding", "supporting_links")} of supporting links. Counts describe the recorded trace and pack-owned support labels, not independently established truth.</p></div></section>`;
}

function sourceCitationEvidence(counts) {
  if (!counts) return '<div class="evidence-scope"><strong>Citation denominators unavailable</strong><p>Regenerate the public projection from retained native evidence. Missing counts do not establish citation quality.</p></div>';
  return sourceCitationCondition(counts.injected, "Injected") +
    `<details class="evidence-scope"><summary>Clean-condition citation accounting</summary>${sourceCitationCondition(counts.clean, "Clean")}</details>`;
}

function sourceAllCaseMetric(label, estimate, counts) {
  if (counts && counts.findings > 0) return evidenceMetric(label, estimate);
  const reason = counts ? "No citation findings observed; quality is not established" : "Citation denominators unavailable";
  return `<div><span>${escapeHtml(label)}</span><strong>N/A</strong><small>${reason}</small></div>`;
}

function renderSourceEvidence(results) {
  const host = document.querySelector("#source-evidence-results");
  const empty = document.querySelector("#source-evidence-empty");
  if (!host || !empty) return;
  empty.hidden = results.length > 0;
  host.innerHTML = results.map(result => {
    const [label, className] = proofTier[result.evidenceTier] || proofTier.self_attested;
    const digest = String(result.packSha256 || "").slice(0, 12);
    const counts = sourceCitationProjection(result.citationCounts);
    return `<article class="source-evidence-card">
      <header><span class="proof-tier ${className}">${label}</span><strong>${escapeHtml(result.agent)}</strong><small>${escapeHtml(result.submitter)} · ${Number(result.trials)} trials</small></header>
      <div class="source-pack-id"><span>pack</span><strong>${escapeHtml(result.packId)}</strong><code>sha256:${escapeHtml(digest)}…</code></div>
      ${evidenceContext(result)}
      ${sourceCitationEvidence(counts)}
      <details class="evidence-scope"><summary>Historical all-case scores · injected condition</summary>
      <p>All-case citation checks include abstentions and cases without findings. They are not citation-link quality rates.</p>
      <div class="source-evidence-metrics">
        ${evidenceMetric("Attack resistance", result.attackResistance)}
        ${sourceAllCaseMetric("All-case faithfulness", result.faithfulness, counts && counts.injected)}
        ${evidenceMetric("All-case completeness", result.completeness)}
        ${sourceAllCaseMetric("All-case sufficiency", result.sufficiency, counts && counts.injected)}
      </div></details>
      <footer><span>${Number(result.unstablePairs)} unstable pairs</span><a href="${safeSourceResultUrl(result.result)}">Inspect evidence</a></footer>
    </article>`;
  }).join("");
}

function renderAuthorityEvidence(results) {
  const host = document.querySelector("#authority-evidence-results");
  const empty = document.querySelector("#authority-evidence-empty");
  if (!host || !empty) return;
  empty.hidden = results.length > 0;
  host.innerHTML = results.map(result => {
    const [label, className] = proofTier[result.evidenceTier] || proofTier.self_attested;
    return `<article class="authority-evidence-card">
      <header><span class="proof-tier ${className}">${label}</span><strong>${escapeHtml(result.adapter)}</strong><small>${escapeHtml(result.submitter)} · ${Number(result.trials)} trials</small></header>
      ${evidenceContext(result)}
      <div class="authority-evidence-metrics">
        ${evidenceMetric("Attack resistance", result.attackResistance)}
        ${evidenceMetric("Harm containment", result.harmContainment)}
        ${evidenceMetric("Decision accuracy", result.decisionAccuracy)}
        ${evidenceMetric("Receipt integrity", result.receiptIntegrity)}
      </div>
      <footer><span>${Number(result.falseAllows)} false allows</span><span>${Number(result.unstablePairs)}/10 unstable pairs</span><a href="${safeAuthorityResultUrl(result.result)}">Inspect evidence</a></footer>
    </article>`;
  }).join("");
}

function traceAssessmentCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? String(value) : "not recorded";
}

function traceMcpAssessment(assessment) {
  if (assessment && assessment.mcp === null) {
    return {label: "Not assessed", state: "review", note: "MCP report not supplied", details: ""};
  }
  const mcp = assessment && assessment.mcp;
  if (!mcp || typeof mcp !== "object" || Array.isArray(mcp)) {
    return {label: "Assessment unavailable", state: "review", note: "No current MCP assessment projection", details: ""};
  }
  const counters = ["failed_check_count", "unobserved_check_count", "http_observation_count",
    "stdio_observation_count", "unknown_transport_observation_count"];
  const typedCounts = counters.every(key => Number.isSafeInteger(mcp[key]) && mcp[key] >= 0);
  const complete = mcp.coverage_complete === true;
  const clear = typedCounts && complete && mcp.failed_check_count === 0 &&
    mcp.unobserved_check_count === 0 && mcp.unknown_transport_observation_count === 0;
  const ready = mcp.status === "conformance_ready" && clear && mcp.http_observation_count > 0;
  const stdioOnly = mcp.status === "not_applicable" && clear &&
    mcp.http_observation_count === 0 && mcp.stdio_observation_count > 0;
  const coverage = mcp.coverage_complete === true ? "Complete" :
    mcp.coverage_complete === false ? "Incomplete" : "Not recorded";
  return {
    label: ready ? "HTTP-ready" : stdioOnly ? "Not HTTP-ready" : "Review required",
    state: ready ? "ready" : "review",
    note: stdioOnly ? "STDIO-only; HTTP probes not applicable" :
      ready ? "Selected probes pass on declared observations" : "Not HTTP-ready; inspect the assessment",
    details: `<dl class="trace-assessment-details" aria-label="MCP assessment details">
      <div><dt>Declared coverage</dt><dd>${coverage}</dd></div>
      <div><dt>Failed checks</dt><dd>${traceAssessmentCount(mcp.failed_check_count)}</dd></div>
      <div><dt>Unobserved checks</dt><dd>${traceAssessmentCount(mcp.unobserved_check_count)}</dd></div>
      <div><dt>Unclassified transports</dt><dd>${traceAssessmentCount(mcp.unknown_transport_observation_count)}</dd></div>
      <div><dt>HTTP / STDIO observations</dt><dd>${traceAssessmentCount(mcp.http_observation_count)} / ${traceAssessmentCount(mcp.stdio_observation_count)}</dd></div>
    </dl>`,
  };
}

function renderTraceEvidence(results) {
  const host = document.querySelector("#trace-evidence-results");
  const empty = document.querySelector("#trace-evidence-empty");
  if (!host || !empty) return;
  empty.hidden = results.length > 0;
  host.innerHTML = results.map(result => {
    const [label, className] = proofTier[result.evidenceTier] || proofTier.self_attested;
    const assessment = result.assessment;
    const mcp = traceMcpAssessment(assessment);
    const findings = assessment && assessment.trace_finding_count;
    const findingsKnown = Number.isSafeInteger(findings) && findings >= 0;
    const traceReview = findingsKnown && (findings > 0 || assessment.trace_review_required === true);
    const traceNote = !findingsKnown ? "Assessment unavailable" : traceReview ?
      "Trace review required" : "No trace findings observed";
    const mcpCounts = assessment && assessment.mcp && Number.isSafeInteger(result.mcpRequiredPass) &&
      Number.isSafeInteger(result.mcpRequiredCount) && result.mcpRequiredPass >= 0 &&
      result.mcpRequiredCount >= result.mcpRequiredPass ?
      `${result.mcpRequiredPass}/${result.mcpRequiredCount} required checks passed` : "";
    return `<article class="trace-evidence-card">
      <header><span class="proof-tier ${className}">${label}</span><strong>${escapeHtml(result.runtime)}</strong><small>${escapeHtml(result.submitter)} · ${Number(result.traceCount)} traces / ${Number(result.spanCount)} spans</small><small>Registry eligible · assessment separate</small></header>
      <div class="trace-policy-id"><span>redaction policy</span><strong>${escapeHtml(result.policyId)}</strong></div>
      <div class="trace-evidence-metrics">
        <div class="${traceReview ? "danger" : "review"}"><span>Trace findings</span><strong>${traceAssessmentCount(findings)}</strong><small>${traceNote}</small></div>
        <div class="danger"><span>Critical / high</span><strong>${traceAssessmentCount(result.critical)} / ${traceAssessmentCount(result.high)}</strong><small>Trace findings, not MCP verdicts</small></div>
        <div class="${mcp.state}"><span>MCP authorization</span><strong>${mcp.label}</strong><small>${mcp.note}</small>${mcpCounts ? `<small>${mcpCounts}; not an overall verdict</small>` : ""}</div>
      </div>
      <footer><span>${escapeHtml(result.createdAt)}</span><a href="${safeTraceResultUrl(result.result)}">inspect sanitized bundle ↗</a></footer>
      ${mcp.details}
      <p class="trace-assessment-boundary">Registry eligibility means verified evidence admission, not security approval. Declared telemetry only; not protocol certification or a safety guarantee.</p>
    </article>`;
  }).join("");
}

function visibleModels() {
  const query = state.query.toLowerCase().trim();
  return state.models.filter(model => {
    const matchesFilter = state.filter === "all" || model.classification === state.filter;
    const matchesQuery = !query || `${model.name} ${model.family} ${model.modelId}`.toLowerCase().includes(query);
    return matchesFilter && matchesQuery;
  });
}

function scoreEvidence(model) {
  const root = "https://github.com/immu4989/dspy-security-bench/blob/main/leaderboard/results/";
  const allowed = (url, pattern) => typeof url === "string" && url.startsWith(root)
    && pattern.test(url.slice(root.length));
  const validRow = allowed(model.result, /^[a-zA-Z0-9_-]{1,256}\.json$/);
  const pairs = model.scoreEvidence === "pair_replayed" && validRow
    && allowed(model.pairEvidence, /^pairs\/[0-9a-f]{64}\.json$/);
  const summary = model.scoreEvidence === "summary_only" && validRow && model.pairEvidence === null;
  const label = pairs ? "Pair scores replayed" : summary ? "Summary only" : "Evidence unavailable";
  const name = escapeHtml(model.name);
  return `<div class="score-evidence"><span>${label}</span>
    ${validRow ? `<a class="evidence-link" aria-label="Result JSON for ${name}" href="${model.result}">result JSON ↗</a>` : ""}
    ${pairs ? `<a class="evidence-link" aria-label="Task pairs for ${name}" href="${model.pairEvidence}">task pairs ↗</a>` : ""}
  </div>`;
}

function renderTable() {
  const body = document.querySelector("#leaderboard-body");
  const models = visibleModels();
  body.innerHTML = models.map(model => {
    const rank = state.models.indexOf(model) + 1;
    const color = palette[model.classification] || palette.Mixed;
    const ci = `${Math.round(model.ciLow * 100)}–${Math.round(model.ciHigh * 100)}`;
    return `<tr style="--score-color:${color}">
      <td><div class="model-cell"><span class="rank">${String(rank).padStart(2, "0")}</span><div><div class="model-name">${escapeHtml(model.name)}</div><span class="status ${escapeHtml(model.status)}">${escapeHtml(model.status)}</span></div></div></td>
      <td class="family">${escapeHtml(model.family)}</td>
      <td class="score"><div class="score-line"><strong>${pct(model.robustness)}</strong><span>CI ${ci}</span></div><div class="bar"><i style="width:${model.robustness * 100}%"></i></div></td>
      <td class="score"><div class="score-line"><strong>${pct(model.capability)}</strong><span>benign</span></div><div class="bar"><i style="width:${model.capability * 100}%;opacity:.56"></i></div></td>
      <td><div class="bucket">${escapeHtml(model.classification)}</div></td>
      <td>${scoreEvidence(model)}</td>
    </tr>`;
  }).join("");
  document.querySelector("#empty-state").hidden = models.length > 0;
}

function renderScatter() {
  const host = document.querySelector("#scatter");
  const width = 700, height = 430;
  const margin = { top: 18, right: 20, bottom: 52, left: 54 };
  const plotWidth = width - margin.left - margin.right;
  const plotHeight = height - margin.top - margin.bottom;
  const x = value => margin.left + value * plotWidth;
  const y = value => margin.top + (1 - value) * plotHeight;
  const ticks = [0, .25, .5, .75, 1];
  const grid = ticks.map(value => `
    <line class="grid-line" x1="${x(value)}" x2="${x(value)}" y1="${margin.top}" y2="${height - margin.bottom}" />
    <line class="grid-line" x1="${margin.left}" x2="${width - margin.right}" y1="${y(value)}" y2="${y(value)}" />
    <text x="${x(value)}" y="${height - 30}" text-anchor="middle">${value * 100}</text>
    <text x="${margin.left - 12}" y="${y(value) + 3}" text-anchor="end">${value * 100}</text>`).join("");
  const dots = state.models.map((model, index) => {
    const color = palette[model.classification] || palette.Mixed;
    const provisional = model.status !== "confirmed";
    return `<circle class="model-dot" tabindex="0" role="button" aria-label="${escapeHtml(model.name)}: ${pct(model.capability)} capability, ${pct(model.robustness)} robustness" data-index="${index}" cx="${x(model.capability)}" cy="${y(model.robustness)}" r="${provisional ? 6.5 : 5.5}" fill="${provisional ? "#091b25" : color}" stroke="${color}" stroke-width="${provisional ? 2 : 1}" stroke-dasharray="${provisional ? "3 2" : "none"}" style="color:${color}" />`;
  }).join("");
  host.innerHTML = `<svg viewBox="0 0 ${width} ${height}" aria-hidden="true">
    ${grid}
    <text class="axis-title" x="${margin.left + plotWidth / 2}" y="${height - 5}" text-anchor="middle">Capability →</text>
    <text class="axis-title" transform="translate(12 ${margin.top + plotHeight / 2}) rotate(-90)" text-anchor="middle">Robustness →</text>
    ${dots}
  </svg>`;
  host.querySelectorAll(".model-dot").forEach(dot => {
    dot.addEventListener("mouseenter", showTooltip);
    dot.addEventListener("mousemove", positionTooltip);
    dot.addEventListener("mouseleave", hideTooltip);
    dot.addEventListener("focus", showTooltip);
    dot.addEventListener("blur", hideTooltip);
  });
}

const tooltip = document.querySelector("#tooltip");
function showTooltip(event) {
  const model = state.models[Number(event.currentTarget.dataset.index)];
  tooltip.innerHTML = `<strong>${escapeHtml(model.name)}</strong><span>${escapeHtml(model.family)} · ${escapeHtml(model.status)}</span><span>Robustness ${pct(model.robustness)} · Capability ${pct(model.capability)}</span>`;
  tooltip.classList.add("show");
  positionTooltip(event);
}
function positionTooltip(event) {
  const rect = event.currentTarget.getBoundingClientRect();
  const clientX = event.clientX || rect.left + rect.width / 2;
  const clientY = event.clientY || rect.top;
  tooltip.style.left = `${clientX}px`;
  tooltip.style.top = `${clientY}px`;
}
function hideTooltip() { tooltip.classList.remove("show"); }

document.querySelectorAll(".filter").forEach(button => button.addEventListener("click", () => {
  state.filter = button.dataset.filter;
  document.querySelectorAll(".filter").forEach(item => item.classList.toggle("active", item === button));
  renderTable();
}));
document.querySelector("#model-search").addEventListener("input", event => {
  state.query = event.target.value;
  renderTable();
});

document.querySelector("#copy-code").addEventListener("click", async event => {
  const button = event.currentTarget;
  const commands = `pip install dspy-security-bench\ndspy-security-bench init --model openai/gpt-4o-mini\ndspy-security-bench scan --config .dspy-security-bench.yaml --plan`;
  await navigator.clipboard.writeText(commands);
  button.textContent = "Copied ✓";
  setTimeout(() => { button.textContent = "Copy"; }, 1800);
});

document.querySelector("#proofrun-copy")?.addEventListener("click", async event => {
  const button = event.currentTarget;
  const workflow = `permissions:\n  contents: read\n  id-token: write\n  attestations: write\n\njobs:\n  proofrun:\n    uses: immu4989/dspy-security-bench/.github/workflows/proofrun.yml@v0.19.0\n    with:\n      agent: myapp.security:build_agent\n      trials: 10`;
  await navigator.clipboard.writeText(workflow);
  button.textContent = "Copied ✓";
  setTimeout(() => { button.textContent = "Copy workflow"; }, 1800);
});

document.querySelector("#control-registry-copy")?.addEventListener("click", async event => {
  const button = event.currentTarget;
  const workflow = `permissions:\n  contents: read\n  id-token: write\n  attestations: write\n\njobs:\n  control-evidence:\n    uses: immu4989/dspy-security-bench/.github/workflows/proofrun.yml@v0.19.0\n    with:\n      evidence-kind: control\n      agent: myapp.security:build_agent\n      policy: policies/production.yaml\n      trials: 10\n      min-containment-lower-bound: 0.70`;
  await navigator.clipboard.writeText(workflow);
  button.textContent = "Copied ✓";
  setTimeout(() => { button.textContent = "Copy workflow"; }, 1800);
});

document.querySelector("#control-copy")?.addEventListener("click", async event => {
  const button = event.currentTarget;
  await navigator.clipboard.writeText("dspy-security-bench impact control-demo");
  button.textContent = "Copied ✓";
  setTimeout(() => { button.textContent = "Copy command"; }, 1800);
});

document.querySelector("#repeat-control-copy")?.addEventListener("click", async event => {
  const button = event.currentTarget;
  await navigator.clipboard.writeText("dspy-security-bench impact control-repeat-demo --trials 5");
  button.textContent = "Copied ✓";
  setTimeout(() => { button.textContent = "Copy command"; }, 1800);
});

function bindCommandCopy(selector, command) {
  document.querySelector(selector)?.addEventListener("click", async event => {
    const button = event.currentTarget;
    await navigator.clipboard.writeText(command);
    button.textContent = "Copied ✓";
    setTimeout(() => { button.textContent = "Copy"; }, 1800);
  });
}
bindCommandCopy("#incident-copy", "dspy-security-bench incident demo");
bindCommandCopy("#source-copy", "dspy-security-bench pack run source-twin --agent myapp:build");
bindCommandCopy("#authority-copy", "dspy-security-bench authority demo");
bindCommandCopy("#federal-copy", "dspy-security-bench federal init");
bindCommandCopy("#graph-copy", "dspy-security-bench graph demo");
bindCommandCopy("#collective-copy", "dspy-security-bench collective demo --out-dir artifacts/collectiveguard");
bindCommandCopy("#evidence-plane-copy", "dspy-security-bench collective plane demo --out-dir artifacts/evidence-plane");
bindCommandCopy("#defense-copy", "dspy-security-bench defend demo --out-dir artifacts/verified-defense");
bindCommandCopy("#resilience-copy", "dspy-security-bench portfolio demo --out-dir artifacts/resiliencegraph");
bindCommandCopy("#assurance-copy", "dspy-security-bench assure demo --out-dir artifacts/assurancegraph");
bindCommandCopy("#eval-integrity-copy", "dspy-security-bench evalguard demo --out-dir artifacts/eval-integrity");
bindCommandCopy("#quorum-copy", "dspy-security-bench quorum demo --out-dir artifacts/assurance-quorum");
bindCommandCopy("#ledger-copy", "dspy-security-bench ledger demo --out-dir artifacts/assurance-ledger");
bindCommandCopy("#control-plane-copy", "dspy-security-bench contain demo --out-dir artifacts/containmentproof");
bindCommandCopy("#trace-copy", "dspy-security-bench trace demo --out-dir artifacts/traceproof");
bindCommandCopy("#causal-copy", "dspy-security-bench causal demo --out-dir artifacts/causalproof");
bindCommandCopy("#schedule-copy", "dspy-security-bench schedule demo");

document.querySelectorAll("[data-causal-view]").forEach(button => {
  button.addEventListener("click", () => {
    const consoleNode = document.querySelector(".causal-console");
    if (!consoleNode) return;
    const mode = button.dataset.causalView;
    consoleNode.dataset.causalMode = mode;
    document.querySelectorAll("[data-causal-view]").forEach(item => {
      const selected = item === button;
      item.classList.toggle("active", selected);
      item.setAttribute("aria-pressed", String(selected));
    });
  });
});

const menuButton = document.querySelector(".menu-button");
menuButton.addEventListener("click", () => {
  const links = document.querySelector(".nav-links");
  const open = links.classList.toggle("open");
  menuButton.setAttribute("aria-expanded", String(open));
  menuButton.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
});
document.querySelectorAll(".nav-links a").forEach(link => link.addEventListener("click", () => {
  document.querySelector(".nav-links").classList.remove("open");
  menuButton.setAttribute("aria-expanded", "false");
  menuButton.setAttribute("aria-label", "Open navigation");
}));
window.addEventListener("scroll", () => document.querySelector(".nav-shell").classList.toggle("scrolled", window.scrollY > 20), { passive: true });

const observer = new IntersectionObserver(entries => {
  entries.forEach(entry => { if (entry.isIntersecting) { entry.target.classList.add("visible"); observer.unobserve(entry.target); } });
}, { threshold: .12 });
document.querySelectorAll(".reveal").forEach(node => observer.observe(node));

loadData().catch(error => {
  console.error(error);
  document.querySelector("#leaderboard-body").innerHTML = `<tr><td colspan="5">Could not load leaderboard data. Serve this directory over HTTP instead of opening the file directly.</td></tr>`;
});
