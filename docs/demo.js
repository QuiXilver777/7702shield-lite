// 7702shield-lite: live browser demo. Uses the repo's real rules (docs/engine-scanner.js, built from src/scanner.mjs).
import { scanText, familyOf } from "./engine-scanner.js";
import { mountDemo, esc } from "./demo-core.js";

export const SAMPLE = {
  lang: ".ts",
  code: `// referral checkout
const USDC_BASE = "0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca";
const processedTxHashes = new Set<string>();
export async function pay(provider: any, calls: any[]) {
  await provider.request({ method: "wallet_sendCalls", params: [{ version: "2.0.0", chainId: "0x2105", atomicRequired: true, calls }] });
}
export function record(receipt: any) {
  for (const log of receipt.logs) {
    if (processedTxHashes.has(receipt.transactionHash)) continue;
    processedTxHashes.add(receipt.transactionHash);
  }
}
export async function isEoa(client: any, a: string) { return (await client.getCode({ address: a })) === "0x"; }
// delegation designator check
export const isDelegated = (code: string) => code.toLowerCase().startsWith("0xef0101");
`,
};

export function scan(text, ext) {
  const family = familyOf(ext) || "js";
  return { findings: scanText(text, "pasted" + ext, family) };
}

const IMPACT = {
  "S7702-L01": "Payments verified against bridged USDbC instead of native Base USDC can be satisfied with a token you did not price in.",
  "S7702-L02": "A delegated EOA carries a 23-byte 0xef0100 code, so code-size EOA checks misclassify smart-wallet users after EIP-7702.",
  "S7702-L03": "tx.origin can execute delegated code, so msg.sender == tx.origin no longer proves a plain EOA.",
  "S7702-L04": "Wallets without atomic batching fail the checkout flow when there is no eth_sendTransaction fallback.",
  "S7702-L05": "One batched transaction can emit several Transfer logs, so a tx-hash-only replay lock can be reused or block legitimate payments.",
  "S7702-L06": "A wrong delegation prefix or length misdetects EIP-7702 delegated accounts.",
};

export function impact(findings) {
  if (!findings.length) return "<b>Estimated impact:</b> none of the six EIP-7702 / EIP-5792 / Base USDC footguns were found in this snippet.";
  const ids = [...new Set(findings.map((f) => f.ruleId))];
  const errs = findings.filter((f) => f.severity === "error").length;
  return "<b>Estimated impact:</b> " + errs + " error-level finding(s) that can put funds or payment verification at risk.<ul>" + ids.map((id) => "<li><code>" + esc(id) + "</code> " + esc(IMPACT[id] || "") + "</li>").join("") + "</ul>";
}

export function init() {
  mountDemo({
    toolName: "7702shield-lite", sample: SAMPLE, scan, impact,
    ctaText: (f) => f.length ? "This browser demo scans one snippet. The free MIT CLI and GitHub Action scan your whole repo; 7702Shield Vault adds the deeper attack suite and fixes." : "Scan a whole repo with the free MIT CLI or GitHub Action.",
    ctaLinks: '<a class="qx-btn" href="https://github.com/QuiXilver777/7702shield-lite">Free MIT CLI + GitHub Action</a> <a class="qx-btn qx-btn-alt" href="https://shield7702-checkout.revenue-agent-jw.workers.dev/">7702Shield Vault: $39 USDC on Base</a>',
  });
}
if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
}
