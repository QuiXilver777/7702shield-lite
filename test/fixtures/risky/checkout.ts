// referral checkout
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
