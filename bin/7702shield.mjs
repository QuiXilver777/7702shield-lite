#!/usr/bin/env node
import fs from "node:fs";
import { scanPaths, formatText, formatSarif, shouldFail, decodeDelegation, RULES, FACTS, VERSION } from "../src/scanner.mjs";

const HELP = [
  "7702shield " + VERSION + " (7702shield-lite, MIT)",
  "Scan Solidity / TS / JS code for EIP-7702 delegation, EIP-5792 batching, Base USDC vs USDbC,",
  "and payment replay-lock footguns.",
  "",
  "Usage:",
  "  7702shield [check] [paths...] [options]     Static scan (default: current directory)",
  "  7702shield decode <eth_getCode result>      Tell whether account code is an EIP-7702 delegation indicator",
  "  7702shield rules                            List rules",
  "  7702shield facts                            Print the verified constants used by the rules",
  "",
  "Options:",
  "  --format text|json     Output format (default text)",
  "  --json                 Alias for --format json",
  "  --sarif                Emit SARIF 2.1.0 (for github/codeql-action/upload-sarif)",
  "  --output <file>        Write output to a file instead of stdout",
  "  --fail-on <level>      error (default), warning, note, or none",
  "  --no-color             Disable ANSI colors",
  "",
  "Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage/runtime error.",
  "Suppress with a \"7702shield-ignore\" comment on the same line, or \"7702shield-ignore-file\" in the file.",
  "",
].join("\n");

function parseArgs(argv) {
  const o = { _: [], format: "text", failOn: "error", color: !!process.stdout.isTTY, sarif: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--format") o.format = argv[++i];
    else if (a === "--json") o.format = "json";
    else if (a === "--sarif") o.sarif = true;
    else if (a === "--output" || a === "-o") o.output = argv[++i];
    else if (a === "--fail-on") o.failOn = argv[++i];
    else if (a === "--no-color") o.color = false;
    else if (a === "-h" || a === "--help") o.help = true;
    else if (a === "-v" || a === "--version") o.version = true;
    else if (a.startsWith("--")) { console.error("Unknown option " + a); process.exit(2); }
    else o._.push(a);
  }
  return o;
}
function emit(o, s) { if (o.output) fs.writeFileSync(o.output, s.endsWith("\n") ? s : s + "\n"); else process.stdout.write(s.endsWith("\n") ? s : s + "\n"); }

function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.help) { process.stdout.write(HELP); return 0; }
  if (o.version) { console.log(VERSION); return 0; }
  let cmd = "check";
  if (["check", "scan", "decode", "rules", "facts"].includes(o._[0])) cmd = o._.shift();
  if (cmd === "rules") { emit(o, o.format === "json" ? JSON.stringify(RULES, null, 2) : RULES.map(r => r.id + "  " + r.severity.padEnd(7) + " " + r.title).join("\n")); return 0; }
  if (cmd === "facts") { emit(o, JSON.stringify(FACTS, null, 2)); return 0; }
  if (cmd === "decode") {
    if (!o._[0]) { console.error("decode needs an eth_getCode result, e.g. 0xef0100<address>"); return 2; }
    emit(o, JSON.stringify(decodeDelegation(o._[0]), null, 2)); return 0;
  }
  const paths = o._.length ? o._ : ["."];
  for (const p of paths) if (!fs.existsSync(p)) { console.error("Path not found: " + p); return 2; }
  if (!["error", "warning", "note", "none"].includes(o.failOn)) { console.error("--fail-on must be error, warning, note or none"); return 2; }
  const result = scanPaths(paths);
  emit(o, o.sarif ? JSON.stringify(formatSarif(result), null, 2) : o.format === "json" ? JSON.stringify({ tool: "7702shield-lite", version: VERSION, ...result }, null, 2) : formatText(result, o.color && !o.output));
  return shouldFail(result.findings, o.failOn) ? 1 : 0;
}
try { process.exitCode = main(); } catch (e) { console.error(e && e.stack || e); process.exitCode = 2; }
