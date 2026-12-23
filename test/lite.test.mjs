import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanText, scanPaths, formatSarif, decodeDelegation, RULES, FACTS } from "../src/scanner.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(HERE, "..", "bin", "7702shield.mjs");
const ids = (fs) => fs.map(f => f.ruleId);
const run = (args) => { try { return { code: 0, out: execFileSync(process.execPath, [BIN, ...args], { cwd: path.join(HERE, ".."), encoding: "utf8" }) }; } catch (e) { return { code: e.status, out: String(e.stdout || "") + String(e.stderr || "") }; } };

test("facts: delegation indicator is 0xef0100 + 20 bytes = 23 bytes", () => {
  assert.equal(FACTS.delegationPrefix, "0xef0100");
  assert.equal(FACTS.delegationIndicatorBytes, 23);
  assert.equal(FACTS.baseNativeUsdc, "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913");
  assert.equal(FACTS.baseBridgedUsdbc, "0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca");
});
test("decodeDelegation recognises a 23-byte designator", () => {
  const d = decodeDelegation("0xef0100" + "ab".repeat(20));
  assert.equal(d.delegated, true); assert.equal(d.delegate, "0x" + "ab".repeat(20));
});
test("decodeDelegation: empty code is not delegated", () => assert.equal(decodeDelegation("0x").delegated, false));
test("decodeDelegation: contract bytecode is not delegated", () => assert.equal(decodeDelegation("0x6080604052").delegated, false));
test("decodeDelegation: wrong length rejected", () => assert.equal(decodeDelegation("0xef0100" + "ab".repeat(19)).delegated, false));
test("decodeDelegation: delegation to zero address is reported as cleared", () => assert.equal(decodeDelegation("0xef0100" + "00".repeat(20)).cleared, true));

test("L01 USDbC without native USDC", () => assert.deepEqual(ids(scanText('const t = "0xD9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA";', "a.ts", "js")), ["S7702-L01"]));
test("L01 silent when native USDC also present", () => assert.equal(scanText('const a="0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca"; const b="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";', "a.ts", "js").length, 0));
test("L02 solidity inline extcodesize", () => assert.ok(ids(scanText("require(a.code.length == 0);", "a.sol", "sol")).includes("S7702-L02")));
test("L02 solidity assembly extcodesize", () => assert.ok(ids(scanText("assembly { s := extcodesize(a) }\nreturn s == 0;", "a.sol", "sol")).includes("S7702-L02")));
test("L02 js getCode empty", () => assert.ok(ids(scanText('const eoa = (await c.getCode({ address })) === "0x";', "a.ts", "js")).includes("S7702-L02")));
test("L02 js isContract", () => assert.ok(ids(scanText("if (await isContract(addr)) revert();", "a.ts", "js")).includes("S7702-L02")));
test("L03 tx.origin == msg.sender", () => assert.ok(ids(scanText("require(msg.sender == tx.origin);", "a.sol", "sol")).includes("S7702-L03")));
test("L04 sendCalls without fallback", () => assert.ok(ids(scanText('provider.request({ method: "wallet_sendCalls", params: [x] });', "a.ts", "js")).includes("S7702-L04")));
test("L04 sendCalls with eth_sendTransaction fallback is fine", () => assert.equal(scanText('await provider.request({ method: "wallet_sendCalls" });\nawait provider.request({ method: "eth_sendTransaction" });', "a.ts", "js").length, 0));
test("L05 tx-hash-only replay lock", () => assert.ok(ids(scanText("const processedTxHashes = new Set();\nfor (const log of receipt.logs) { if (processedTxHashes.has(receipt.transactionHash)) continue; }", "a.ts", "js")).includes("S7702-L05")));
test("L05 (tx hash, log index) lock is fine", () => assert.equal(scanText("const processedTxHashes = new Set();\nfor (const log of receipt.logs) { const k = receipt.transactionHash + ':' + log.logIndex; processedTxHashes.add(k); }", "a.ts", "js").length, 0));
test("L06 wrong designator prefix", () => assert.ok(ids(scanText('const delegated = code.startsWith("0xef0101"); // 7702', "a.ts", "js")).includes("S7702-L06")));
test("L06 correct designator prefix is fine", () => assert.equal(scanText('const delegated = code.startsWith("0xef0100"); // 7702', "a.ts", "js").length, 0));
test("inline ignore comment", () => assert.equal(scanText("require(tx.origin == msg.sender); // 7702shield-ignore", "a.sol", "sol").length, 0));
test("file ignore comment", () => assert.equal(scanText("// 7702shield-ignore-file\nrequire(tx.origin == msg.sender);", "a.sol", "sol").length, 0));

test("fixtures: risky directory triggers all six lite rules", () => {
  const r = scanPaths([path.join(HERE, "fixtures", "risky")]);
  const got = new Set(r.findings.map(f => f.ruleId));
  for (const rule of RULES) assert.ok(got.has(rule.id), "missing " + rule.id);
  assert.equal(r.summary.error, 4);
});
test("fixtures: clean directory has no findings", () => assert.equal(scanPaths([path.join(HERE, "fixtures", "clean")]).findings.length, 0));
test("SARIF is valid 2.1.0 shape", () => {
  const s = formatSarif(scanPaths([path.join(HERE, "fixtures", "risky")]));
  assert.equal(s.version, "2.1.0"); assert.equal(s.runs[0].tool.driver.rules.length, 6); assert.ok(s.runs[0].results.length >= 6);
  assert.ok(s.runs[0].results.every(x => x.locations[0].physicalLocation.region.startLine >= 1));
});
test("CLI exits 1 on errors", () => assert.equal(run(["check", "test/fixtures/risky", "--no-color"]).code, 1));
test("CLI exits 0 on clean", () => assert.equal(run(["check", "test/fixtures/clean", "--no-color"]).code, 0));
test("CLI exits 0 with --fail-on none", () => assert.equal(run(["check", "test/fixtures/risky", "--fail-on", "none"]).code, 0));
test("CLI exits 2 on missing path", () => assert.equal(run(["check", "does-not-exist"]).code, 2));
test("CLI JSON output", () => { const j = JSON.parse(run(["check", "test/fixtures", "--json", "--fail-on", "none"]).out); assert.equal(j.tool, "7702shield-lite"); assert.equal(j.filesScanned, 4); });
test("CLI SARIF output", () => { const j = JSON.parse(run(["check", "test/fixtures/risky", "--sarif", "--fail-on", "none"]).out); assert.equal(j.version, "2.1.0"); });
test("CLI rules lists 6 rules", () => assert.equal(run(["rules"]).out.trim().split("\n").length, 6));
test("CLI decode", () => assert.equal(JSON.parse(run(["decode", "0xef0100" + "cd".repeat(20)]).out).delegated, true));
test("CLI --version", () => assert.equal(run(["--version"]).out.trim(), "1.0.0"));
test("action.yml exists and runs the CLI", () => { const a = fs.readFileSync(path.join(HERE, "..", "action.yml"), "utf8"); assert.match(a, /bin\/7702shield\.mjs/); assert.match(a, /using: "composite"/); });
