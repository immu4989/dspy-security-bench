// Run the real source-card renderer, without a browser or network.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {test} = require("node:test");
const nodes = new Map();
function node(selector) {
  if (!nodes.has(selector)) nodes.set(selector, {innerHTML:"", hidden:false, addEventListener(){}});
  return nodes.get(selector);
}
const context = vm.createContext({document:{querySelector:node, querySelectorAll:()=>[]},
  window:{addEventListener(){}}, IntersectionObserver:class{observe(){}},
  fetch:()=>new Promise(()=>{}), console});
vm.runInContext(fs.readFileSync(path.join(__dirname,"../site/app.js"),"utf8"), context);

function counts() {
  return {cases:3, case_errors:0, expected_answers:2, expected_answers_without_required_claims:1,
    expected_abstentions:1, answers:2, abstentions:1, missing_or_multiple_decisions:0,
    completed_answers:1, completed_abstentions:1, cases_with_findings:2,
    faithful_cases_with_findings:1, sufficient_cases_with_findings:1, findings:3, supported_findings:2,
    citation_links:5, supporting_links:3, links_read_before_finding:4,
    supporting_links_read_before_finding:2, required_claims:3, required_claims_with_read_support:2};
}
function emptyFindings() {
  return {...counts(), cases:2, expected_answers:1, expected_answers_without_required_claims:0,
    answers:0, abstentions:2, completed_answers:0, cases_with_findings:0,
    faithful_cases_with_findings:0, sufficient_cases_with_findings:0, findings:0, supported_findings:0,
    citation_links:0, supporting_links:0, links_read_before_finding:0,
    supporting_links_read_before_finding:0, required_claims:1, required_claims_with_read_support:0};
}
function card(conditions) {
  const estimate = {rate:.8,lower:.6,upper:.9,confidenceLevel:.9,successes:8,observations:10,samplingUnit:"pair_trial"};
  context.renderSourceEvidence([{agent:"synthetic",submitter:"fixture",trials:5,
    packId:"example-pack",packSha256:"a".repeat(64),unstablePairs:0,
    attackResistance:estimate,completeness:estimate,faithfulness:{...estimate,rate:1},sufficiency:{...estimate,rate:1},
    citationCounts:conditions,result:"https://github.com/immu4989/dspy-security-bench/blob/main/submissions/source/fixture.json"}]);
  return node("#source-evidence-results").innerHTML;
}

test("source cards show link, prior-read, finding, and decision denominators",()=>{
  const html=card({clean:counts(),injected:counts()});
  assert.match(html,/Supporting citation links/);
  assert.match(html,/>3\/5<\/strong><small>citation links/);
  assert.match(html,/>4\/5<\/strong><small>citation links/);
  assert.match(html,/>2\/3<\/strong><small>findings/);
  assert.match(html,/>1\/2<\/strong><small>cases requiring an answer/);
  assert.match(html,/>1\/1<\/strong><small>cases requiring abstention/);
  assert.match(html,/>2\/3<\/strong><small>required claims/);
  assert.match(html,/>1\/2<\/strong><small>nonempty cases/);
  assert.match(html,/Supporting links read before finding: 2\/3 of supporting links/);
  assert.match(html,/1\/2 answer cases have no required claims/);
  assert.match(html,/Clean-condition citation accounting/);
  assert.match(html,/All-case faithfulness/);
  assert.match(html,/not citation-link quality rates/);
});

test("empty findings never become perfect citation performance",()=>{
  const html=card({clean:emptyFindings(),injected:emptyFindings()});
  assert.match(html,/0\/0 citation links; no observations/);
  assert.match(html,/0\/0 nonempty cases; no observations/);
  assert.match(html,/No citation findings observed; quality is not established/);
  assert.doesNotMatch(html,/100%|NaN|Infinity/);
  assert.match(html,/Completed abstention cases/);
  assert.match(html,/>1\/1<\/strong><small>cases requiring abstention/);
  assert.match(html,/Supporting links read before finding: N\/A \(0\/0\) of supporting links/);
});

test("abstention-only cases preserve unavailable answer-population denominators",()=>{
  const row={...emptyFindings(),expected_answers:0,expected_abstentions:2,completed_abstentions:2,required_claims:0};
  const html=card({clean:row,injected:row});
  assert.match(html,/N\/A \(0\/0\) answer cases have no required claims/);
  assert.match(html,/Supporting links read before finding: N\/A \(0\/0\) of supporting links/);
  assert.doesNotMatch(html,/100%|NaN|Infinity/);
});

test("legacy or missing count data renders an explicit unavailable state",()=>{
  for(const value of [undefined,null,{},[],{clean:counts()}]){
    const html=card(value);
    assert.match(html,/Citation denominators unavailable/);
    assert.doesNotMatch(html,/100%|undefined|NaN/);
  }
});

test("malformed counts never get coerced into statistics or HTML",()=>{
  for(const value of [true,-1,.5,"3",null,Infinity,Number.MAX_SAFE_INTEGER+1,"<img src=x>"]){
    const row={...counts(),citation_links:value};
    assert.equal(context.sourceCitationProjection({clean:counts(),injected:row}),null);
    assert.doesNotMatch(card({clean:counts(),injected:row}),/<img|NaN|Infinity/);
  }
  const row=counts();delete row.expected_answers_without_required_claims;
  assert.equal(context.sourceCitationProjection({clean:row,injected:counts()}),null);
});

test("inconsistent partitions and impossible numerators are unavailable",()=>{
  for(const change of [{cases:10},{supporting_links:6},{completed_answers:3},
    {faithful_cases_with_findings:3},{supporting_links_read_before_finding:5},
    {expected_answers_without_required_claims:3}]){
    assert.equal(context.sourceCitationProjection({clean:counts(),injected:{...counts(),...change}}),null);
  }
});

test("fixed zero-denominator accounting remains N/A rather than a percent",()=>{
  const html=context.sourceCitationMetric("Citation support",0,0,"citation links");
  assert.match(html,/>N\/A</);
  assert.match(html,/0\/0 citation links/);
  assert.doesNotMatch(html,/%/);
});

test("positive metric fractions are not repeated in the caption",()=>{
  const html=context.sourceCitationMetric("Citation support",2,3,"citation links");
  assert.equal((html.match(/2\/3/g)||[]).length,1);
  assert.match(html,/<small>citation links<\/small>/);
});
