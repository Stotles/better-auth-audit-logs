// Copies each dist/**/*.d.ts to a .d.cts with .cjs specifiers: in a "type": "module" package
// TypeScript reads .d.ts as ESM, so the `require` entry points need their own CommonJS types.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const RELATIVE_JS_SPECIFIER = /(["'])(\.{1,2}\/[^"']*)\.js\1/g;

function* declarationFiles(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* declarationFiles(path);
    else if (entry.name.endsWith(".d.ts")) yield path;
  }
}

for (const file of declarationFiles("dist")) {
  const source = readFileSync(file, "utf8");
  writeFileSync(file.replace(/\.d\.ts$/, ".d.cts"), source.replace(RELATIVE_JS_SPECIFIER, "$1$2.cjs$1"));
}
