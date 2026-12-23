const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const consumedLogs = new Set<string>(); // "txHash:logIndex"
export async function pay(provider: any, from: string, calls: any[]) {
  const caps = await provider.request({ method: "wallet_getCapabilities", params: [from, ["0x2105"]] });
  const atomic = caps?.["0x2105"]?.atomic?.status;
  if (atomic === "supported" || atomic === "ready") {
    return provider.request({ method: "wallet_sendCalls", params: [{ version: "2.0.0", from, chainId: "0x2105", atomicRequired: true, calls }] });
  }
  for (const c of calls) await provider.request({ method: "eth_sendTransaction", params: [{ from, to: c.to, data: c.data }] }); // fallback
}
export function record(receipt: any) {
  receipt.logs.forEach((log: any, i: number) => {
    if (log.address.toLowerCase() !== USDC) return;
    const key = receipt.transactionHash + ":" + (log.logIndex ?? i);
    if (consumedLogs.has(key)) return;
    consumedLogs.add(key);
  });
}
export const isDelegated = (code: string) => code.length === 48 && code.toLowerCase().startsWith("0xef0100");
