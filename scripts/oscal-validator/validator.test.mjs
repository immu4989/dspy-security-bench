import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { compileSchema } from "./validator.mjs";

test("ECMAScript Unicode property patterns are enforced", () => {
  const check = compileSchema({ type: "string", pattern: "^\\p{L}+$" });
  assert.equal(check("café雪").valid, true);
  assert.equal(check("café1").keyword, "pattern");
});

test("format assertions are active, including calendar validity", () => {
  for (const [format, valid, invalid] of [
    ["date-time", "2026-11-19T12:00:00Z", "2026-02-30T12:00:00Z"],
    ["uri", "https://agency.example/ap", "https://PRIVATE has-space"],
    ["uri-reference", "#assessment-plan", "PRIVATE has-space"],
    ["email", "owner@example.com", "PRIVATE@@example.com"],
  ]) {
    const check = compileSchema({ type: "string", format });
    assert.equal(check(valid).valid, true);
    assert.equal(check(invalid).keyword, "format");
  }
});

test("unknown formats and unresolved references fail compilation", () => {
  assert.throws(() => compileSchema({ type: "string", format: "unknown-private-format" }));
  assert.throws(() => compileSchema({ $ref: "https://invalid.example/not-retrieved.json" }));
});

test("validation does not coerce, insert defaults, or remove extra members", () => {
  const check = compileSchema({
    type: "object", properties: { count: { type: "integer", default: 5 } },
    required: ["count"], additionalProperties: false,
  });
  for (const input of [{}, { count: "1" }, { count: 1, PRIVATE: true }]) {
    const before = structuredClone(input);
    assert.equal(check(input).valid, false);
    assert.deepEqual(input, before);
  }
  assert.equal(check({ count: 1 }).valid, true);
});

test("error output omits document values, dynamic keys, and instance paths", () => {
  const check = compileSchema({ type: "object", additionalProperties: false });
  const result = check({ PRIVATE: "secret" });
  assert.deepEqual(Object.keys(result).sort(), ["keyword", "schema_path", "valid"]);
  assert.equal(result.keyword, "additionalProperties");
  assert.ok(!JSON.stringify(result).includes("PRIVATE"));
  assert.ok(!JSON.stringify(result).includes("secret"));
});

const models = [
  ["assessment-results", "DSB_OSCAL_ASSESSMENT_SCHEMA", "d4e1e7e17c6662814882810ad64075266964ee1a575759ce3955302fd74edcd9", "assessment-results.json", "assessment-results", "import-ap"],
  ["poam", "DSB_OSCAL_POAM_SCHEMA", "c8f2ce52b3c71299bb0c9e1cd950d48dc79d9f52920c543ac30b3c3f08c2e152", "poam.json", "plan-of-action-and-milestones", "import-ssp"],
];
const requireOfficial = process.env.DSB_REQUIRE_OSCAL_SCHEMAS === "1";

for (const [name, variable, digest, file, root, imported] of models) {
  const path = process.env[variable];
  test(`${name}: pinned official schema and generated/invalid documents`,
    { skip: !requireOfficial && !path }, () => {
      assert.ok(path, `${variable} must identify the pinned schema`);
      assert.ok(process.env.DSB_OSCAL_FIXTURE_DIR, "generated fixture directory required");
      const raw = readFileSync(path);
      assert.equal(createHash("sha256").update(raw).digest("hex"), digest);
      const schema = JSON.parse(raw);
      const before = structuredClone(schema);
      const check = compileSchema(schema);
      const document = JSON.parse(readFileSync(join(process.env.DSB_OSCAL_FIXTURE_DIR, file), "utf8"));
      assert.equal(check(document).valid, true);
      for (const [change, keyword] of [
        [(value) => { value[root].uuid = "PRIVATE-invalid-uuid"; }, "pattern"],
        [(value) => { value[root].metadata.title = "PRIVATE\nsecond line"; }, "pattern"],
        [(value) => { value[root].metadata["last-modified"] = "2026-02-30T12:00:00Z"; }, "pattern"],
        [(value) => { value[root][imported].href = "https://PRIVATE invalid-space"; }, "format"],
        [(value) => { value[root].metadata.version = 1; }, "type"],
        [(value) => { value[root].PRIVATE = "secret"; }, "additionalProperties"],
      ]) {
        const invalid = structuredClone(document);
        change(invalid);
        const result = check(invalid);
        assert.equal(result.valid, false);
        assert.equal(result.keyword, keyword);
        assert.ok(!JSON.stringify(result).includes("PRIVATE"));
      }
      // Check the official Unicode token assertion and the UUID version rule,
      // not just an invented approximation. Preserve all definition contents.
      const token = compileSchema({ definitions: schema.definitions, $ref: "#/definitions/TokenDatatype" });
      assert.equal(token("évaluer_1").valid, true);
      assert.equal(token("PRIVATE:bad-token").keyword, "pattern");
      const uuid = compileSchema({ definitions: schema.definitions, $ref: "#/definitions/UUIDDatatype" });
      assert.equal(uuid("76d6bd92-c020-4ca5-a18d-ed36b4e505e7").valid, true);
      assert.equal(uuid("76d6bd92-c020-7ca5-a18d-ed36b4e505e7").keyword, "pattern");
      assert.deepEqual(schema, before, "official schema must not be weakened or rewritten");
    });
}
