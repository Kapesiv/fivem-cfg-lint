#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { lintFivemServerCfg } from "../src/lint.mjs";

const args = process.argv.slice(2);
const checkSecrets = args.includes("--check-secrets");
const strict = args.includes("--strict");
const jsonMode = args.includes("--json");
const fileArg = args.find((a) => !a.startsWith("-")) || "server.cfg";

let text;
try {
  text = fileArg === "-" ? readFileSync(0, "utf8") : readFileSync(fileArg, "utf8");
} catch (err) {
  console.error(`fivem-cfg-lint: could not read "${fileArg}": ${err.message}`);
  process.exit(2);
}

const result = lintFivemServerCfg(text, { checkSecrets });

if (jsonMode) {
  console.log(JSON.stringify({ file: fileArg, ...result }, null, 2));
} else {
  const isGha = process.env.GITHUB_ACTIONS === "true";
  for (const f of result.findings) {
    const loc = f.line > 0 ? `:${f.line}` : "";
    if (isGha) {
      const level = f.severity === "error" ? "error" : f.severity === "warning" ? "warning" : "notice";
      const lineParam = f.line > 0 ? `,line=${f.line}` : "";
      console.log(`::${level} file=${fileArg}${lineParam}::[${f.rule}] ${f.message}`);
    } else {
      console.log(`${f.severity.toUpperCase().padEnd(7)} ${fileArg}${loc} [${f.rule}] ${f.message}`);
      if (f.fix) console.log(`        fix: ${f.fix}`);
    }
  }
  console.log(
    `\nfivem-cfg-lint: ${result.errorCount} error(s), ${result.warningCount} warning(s), ${result.infoCount} info`,
  );
}

if (result.errorCount > 0 || (strict && result.warningCount > 0)) {
  process.exit(1);
}
