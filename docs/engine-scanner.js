// Browser build generated from src/scanner.mjs by scripts/build-browser.mjs. Do not edit by hand.
// 7702shield-lite scanner engine. Zero dependencies.
// Scans Solidity / Vyper / JS / TS / Python / Rust / Go / config files for EIP-7702 delegation,
// EIP-5792 batching, Base USDC vs USDbC, and payment replay-lock footguns.


export const VERSION = "1.0.0";

/** Verified facts (ethereum/EIPs master, Dec 23, 2026). */
export const FACTS = {
  delegationPrefix: "0xef0100",
  delegationIndicatorBytes: 23, // 3-byte prefix + 20-byte address; EXTCODESIZE of a delegated EOA returns 23
  baseChainIdHex: "0x2105",
  baseNativeUsdc: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  baseBridgedUsdbc: "0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca",
  sendCallsVersion: "2.0.0",
  zeroAddress: "0x0000000000000000000000000000000000000000",
};

export const RULES = [
  { id: "S7702-L01", severity: "error", title: "Bridged USDbC treated as USDC on Base",
    message: "This file references the bridged USDbC token (0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA) without also referencing native USDC on Base (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913). A payment check that accepts USDbC (or any look-alike token) can be satisfied with a token the seller did not price in.",
    fix: "On Base, accept only Transfer logs emitted by native USDC 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 (compare log.address, not the token symbol)." },
  { id: "S7702-L02", severity: "error", title: "EOA test using code size / empty code",
    message: "Checking extcodesize == 0, code.length == 0 or isContract() to decide 'this is an EOA' is wrong after EIP-7702: a delegated EOA has a 23-byte delegation indicator (0xef0100 || address) as its code, so it looks like a contract, and a contract in its constructor has no code yet.",
    fix: "Do not use code size as an identity or authorization check. If you must detect delegation, read the account code with eth_getCode and test for the 23-byte 0xef0100 prefix." },
  { id: "S7702-L03", severity: "warning", title: "tx.origin == msg.sender check",
    message: "EIP-7702 lets tx.origin execute delegated code, which can call other contracts, so msg.sender == tx.origin no longer proves that msg.sender is a plain EOA with no code. The EIP itself notes this breaks require(msg.sender == tx.origin)-style checks.",
    fix: "Replace EOA-only gates with explicit authorization (signatures, roles) and reentrancy guards." },
  { id: "S7702-L04", severity: "warning", title: "wallet_sendCalls without an EOA fallback",
    message: "This file calls EIP-5792 wallet_sendCalls but never falls back to ordinary transactions. Wallets that report atomic.status 'unsupported' (or reject the batch) will fail the flow.",
    fix: "Probe wallet_getCapabilities; use wallet_sendCalls only when atomic.status is 'supported' or 'ready'; otherwise send each call as a normal eth_sendTransaction and verify each receipt." },
  { id: "S7702-L05", severity: "warning", title: "Payment replay lock keyed by tx hash only",
    message: "This file records processed payments by transaction hash but never by log index. One transaction (for example an EIP-5792 atomic batch, a multicall, or a contract paying several orders) can emit several USDC Transfer logs, so a tx-hash-only key either lets one log be reused or blocks legitimate sibling logs.",
    fix: "Store a unique key of (tx_hash, log_index) for every consumed Transfer log." },
  { id: "S7702-L06", severity: "warning", title: "Delegation designator parsed incorrectly",
    message: "This file handles EIP-7702 delegation indicators but uses a prefix other than 0xef0100, or a length other than 23 bytes.",
    fix: "A delegation indicator is exactly 0xef0100 followed by the 20-byte delegate address (23 bytes total). Delegating to 0x0000...0000 clears the code." },
];

const EXT = {
  ".sol": "sol", ".vy": "sol",
  ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js", ".jsx": "js",
  ".py": "py", ".rs": "other", ".go": "other",
  ".json": "cfg", ".toml": "cfg", ".yaml": "cfg", ".yml": "cfg", ".env": "cfg",
};
export const familyOf = (ext) => EXT[ext] || null;

const lineStarts = (t) => { const a = [0]; for (let i = 0; i < t.length; i++) if (t[i] === "\n") a.push(i + 1); return a; };
function posOf(starts, idx) { let lo = 0, hi = starts.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (starts[m] <= idx) lo = m; else hi = m - 1; } return { line: lo + 1, column: idx - starts[lo] + 1 }; }

function mk(rule, text, starts, idx, file, lines) {
  const p = posOf(starts, idx);
  const r = RULES.find(x => x.id === rule);
  return { ruleId: rule, severity: r.severity, file, line: p.line, column: p.column, message: r.message, fix: r.fix, snippet: (lines[p.line - 1] || "").trim().slice(0, 200) };
}

export function scanText(text, file = "<input>", family = "js", opts = {}) {
  const rules = new Set(opts.rules || RULES.map(r => r.id));
  const findings = [];
  if (/7702shield-ignore-file/.test(text)) return findings;
  const starts = lineStarts(text);
  const lines = text.split("\n");
  const lower = text.toLowerCase();
  const add = (id, idx) => { if (rules.has(id)) findings.push(mk(id, text, starts, idx, file, lines)); };

  // L01 USDbC without native USDC
  const ub = lower.indexOf(FACTS.baseBridgedUsdbc);
  if (ub >= 0 && !lower.includes(FACTS.baseNativeUsdc)) add("S7702-L01", ub);

  if (family === "sol") {
    lines.forEach((l, i) => { const m = /\b(\w+)\s*:=\s*extcodesize\s*\(/.exec(l); if (!m) return; const win = lines.slice(i, i + 4).join("\n"); if (new RegExp("\\b" + m[1] + "\\s*(?:==|>)\\s*0\\b").test(win)) add("S7702-L02", starts[i] + m.index); });
    for (const re of [/\bextcodesize\s*\(\s*[^)]*\)\s*(?:==|>)\s*0\b/g, /\.code\.length\s*(?:==|>)\s*0\b/g]) {
      for (const m of text.matchAll(re)) add("S7702-L02", m.index);
    }
    for (const m of text.matchAll(/\btx\.origin\s*==\s*msg\.sender\b|\bmsg\.sender\s*==\s*tx\.origin\b/g)) add("S7702-L03", m.index);
  } else if (family === "js" || family === "py" || family === "other") {
    for (const m of text.matchAll(/\b(?:getCode|get_code)\s*\([^)]*\)[\s\S]{0,40}?(?:===?\s*["']0x["']|\.length\s*(?:===?|<=)\s*(?:0|2)\b)/g)) add("S7702-L02", m.index);
    for (const m of text.matchAll(/\bisContract\s*\(/g)) add("S7702-L02", m.index);
    for (const m of text.matchAll(/\b(?:tx\.origin|txOrigin|transaction\.from)\s*(?:===?|!==?)\s*(?:msg\.sender|msgSender)\b/g)) add("S7702-L03", m.index);
  }

  // L04 wallet_sendCalls without fallback
  const sc = text.search(/wallet_sendCalls/);
  if (sc >= 0) {
    const fallback = /eth_sendTransaction|sendTransaction\s*\(|writeContract\s*\(|sendCallsSync|fallback|two[-_ ]?step|sequential/i.test(text);
    const probes = /wallet_getCapabilities/.test(text);
    if (!fallback && !probes) add("S7702-L04", sc);
    else if (!fallback) add("S7702-L04", sc);
  }

  // L05 replay by tx hash only, in files that verify payments
  const paymentCtx = /Transfer|transfer\b|receipt|payment|paid|settle/i.test(text) && /log/i.test(text);
  if (paymentCtx) {
    const txOnly = /(?:processed|used|seen|claimed|redeemed|consumed|spent)(?:Tx|Txs|TxHashes|Hashes|Transactions|Payments)\w*|processed_tx\w*|used_tx\w*|seen_tx\w*/i.exec(text);
    const hasLogIndex = /log_?index|logIndex|logIdx/i.test(text);
    if (txOnly && !hasLogIndex) add("S7702-L05", txOnly.index);
  }

  // L06 bad designator
  if (/delegat|7702|designator/i.test(text)) {
    for (const m of text.matchAll(/0xef01(?!00)[0-9a-fA-F]{2}/gi)) add("S7702-L06", m.index);
    for (const m of text.matchAll(/(?:delegation|designator|indicator)\w*[^\n]{0,60}?\b(?:length|size|len)\s*(?:===?|!==?)\s*(\d+)/gi)) {
      if (m[1] !== "23" && m[1] !== "46" && m[1] !== "48") add("S7702-L06", m.index);
    }
  }

  const ignored = new Set();
  lines.forEach((l, i) => { if (/7702shield-ignore\b/.test(l)) ignored.add(i + 1); });
  const seen = new Set();
  return findings.filter(f => {
    if (ignored.has(f.line)) return false;
    const k = f.ruleId + ":" + f.line + ":" + f.column; if (seen.has(k)) return false; seen.add(k); return true;
  }).sort((a, b) => a.line - b.line || a.column - b.column);
}

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "out", "cache", "artifacts", "coverage", "target", ".next", "venv", ".venv", "__pycache__", "lib", "typechain", "typechain-types"]);

export function collectFiles(inputs) {
  const files = [];
  const visit = (p) => {
    let st; try { st = fs.statSync(p); } catch { return; }
    if (st.isDirectory()) {
      if (SKIP_DIRS.has(path.basename(p))) return;
      for (const e of fs.readdirSync(p).sort()) visit(path.join(p, e));
    } else if (st.isFile() && st.size <= 2 * 1024 * 1024) {
      if (familyOf(path.extname(p).toLowerCase()) || path.basename(p) === ".env") files.push(p);
    }
  };
  for (const i of inputs) visit(i);
  return files;
}

export function summarize(findings) {
  const s = { error: 0, warning: 0, note: 0, total: findings.length, byRule: {} };
  for (const f of findings) { s[f.severity]++; s.byRule[f.ruleId] = (s.byRule[f.ruleId] || 0) + 1; }
  return s;
}

export function scanPaths(inputs, opts = {}) {
  const files = collectFiles(inputs);
  const findings = [];
  for (const f of files) {
    const family = familyOf(path.extname(f).toLowerCase()) || "cfg";
    let text; try { text = fs.readFileSync(f, "utf8"); } catch { continue; }
    if (text.includes("\u0000")) continue;
    const rel = opts.absolute ? f : path.relative(process.cwd(), f) || f;
    findings.push(...scanText(text, rel.split(path.sep).join("/"), family, opts));
  }
  return { filesScanned: files.length, findings, summary: summarize(findings) };
}

const SEV_RANK = { error: 3, warning: 2, note: 1 };
export function shouldFail(findings, failOn) {
  if (failOn === "none") return false;
  const min = SEV_RANK[failOn] ?? 3;
  return findings.some(f => (SEV_RANK[f.severity] || 0) >= min);
}

export function formatText(result, color = false, name = "7702shield-lite") {
  const c = (code, s) => (color ? "\x1b[" + code + "m" + s + "\x1b[0m" : s);
  const col = { error: "31", warning: "33", note: "36" };
  const lines = [name + " " + VERSION + ": EIP-7702 / EIP-5792 / Base USDC footgun scan", ""];
  let last = null;
  for (const f of result.findings) {
    if (f.file !== last) { lines.push(c("1", f.file)); last = f.file; }
    lines.push("  " + String(f.line).padStart(5) + ":" + String(f.column).padEnd(4) + " " + c(col[f.severity], f.severity.padEnd(7)) + " " + f.ruleId + " " + f.message);
    lines.push("         " + c("2", "> " + f.snippet));
    lines.push("         " + c("2", "fix: " + f.fix));
  }
  if (result.findings.length) lines.push("");
  const s = result.summary;
  lines.push("Scanned " + result.filesScanned + " file(s): " + s.error + " error(s), " + s.warning + " warning(s), " + s.note + " note(s).");
  return lines.join("\n");
}

export function formatSarif(result, name = "7702shield-lite", rules = RULES) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name, informationUri: "https://github.com/QuiXilver777/7702shield-lite", version: VERSION,
        rules: rules.map(r => ({ id: r.id, name: r.title.replace(/[^A-Za-z0-9]/g, ""), shortDescription: { text: r.title }, fullDescription: { text: r.message }, help: { text: r.fix }, defaultConfiguration: { level: r.severity === "error" ? "error" : r.severity === "warning" ? "warning" : "note" } })),
      } },
      results: result.findings.map(f => ({
        ruleId: f.ruleId, level: f.severity === "error" ? "error" : f.severity === "warning" ? "warning" : "note",
        message: { text: f.message + " Fix: " + f.fix },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line, startColumn: f.column } } }],
      })),
    }],
  };
}

/** Decode an account's code (eth_getCode result) and say whether it is an EIP-7702 delegation indicator. */
export function decodeDelegation(code) {
  const h = String(code || "").toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]*$/.test(h) || h.length % 2) return { delegated: false, reason: "invalid hex" };
  if (h.length === 0) return { delegated: false, reason: "empty code (plain EOA or empty account)" };
  if (h.length === 46 && h.startsWith("ef0100")) return { delegated: true, delegate: "0x" + h.slice(6), cleared: h.slice(6) === "0".repeat(40) };
  return { delegated: false, reason: "contract code or non-standard prefix (" + h.length / 2 + " bytes)" };
}
