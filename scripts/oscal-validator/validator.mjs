// Development-only schema engine. Use the Python wrapper for intake, pins,
// private snapshots, and process limits; this module is not an input sandbox.
import Ajv from "ajv";
import addFormats from "ajv-formats";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export function compileSchema(schema) {
  // No coercion, defaults, removal of properties, remote loader, or weakening
  // of schema assertions. All-errors mode is intentionally disabled.
  const ajv = new Ajv({ strict: true, allErrors: false, unicodeRegExp: true, validateFormats: true });
  addFormats(ajv, { mode: "full" });
  const validate = ajv.compile(schema);
  return (document) => {
    const valid = validate(document);
    const error = valid ? null : validate.errors[0];
    // The schema path comes from the pinned schema, not document member names.
    // Do not serialize message, params, instancePath, or data.
    return { valid, keyword: error?.keyword ?? null, schema_path: error?.schemaPath ?? null };
  };
}

function main() {
  try {
    if (process.argv.length !== 4) throw new Error("invalid invocation");
    const schema = JSON.parse(readFileSync(process.argv[2], "utf8"));
    const document = JSON.parse(readFileSync(process.argv[3], "utf8"));
    const result = compileSchema(schema)(document);
    process.stdout.write(JSON.stringify(result));
    process.exitCode = result.valid ? 0 : 1;
  } catch {
    process.stdout.write(JSON.stringify({ valid: null, keyword: null, schema_path: null }));
    process.exitCode = 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
