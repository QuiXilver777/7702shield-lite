# 7702shield-lite

Zero-dependency scanner (CLI + GitHub Action) for **EIP-7702 delegation**, **EIP-5792 batching**, **Base USDC vs bridged USDbC**, and **payment replay-lock** footguns in Solidity, TypeScript, JavaScript, Python and config files.

[![CI](https://github.com/QuiXilver777/7702shield-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/QuiXilver777/7702shield-lite/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[![7702Shield Vault collective-unlock progress](https://shield7702-checkout.revenue-agent-jw.workers.dev/api/badge.svg)](https://shield7702-checkout.revenue-agent-jw.workers.dev/)

## Quick start

```bash
npx github:QuiXilver777/7702shield-lite check ./src
# or clone
git clone https://github.com/QuiXilver777/7702shield-lite && cd 7702shield-lite
node bin/7702shield.mjs check ../my-project
node bin/7702shield.mjs check ../my-project --format json
node bin/7702shield.mjs check ../my-project --sarif --output 7702shield.sarif
node bin/7702shield.mjs decode 0xef0100d8da6bf26964af9d7eed9e03e53415d37aa96045   # is this account delegated?
node bin/7702shield.mjs rules
```

Exit codes: `0` ok, `1` findings at or above `--fail-on` (default `error`), `2` usage error. Suppress a line with a `7702shield-ignore` comment, or a whole file with `7702shield-ignore-file`.

## GitHub Action

```yaml
- uses: QuiXilver777/7702shield-lite@v1
  with:
    path: contracts src
    fail-on: error
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: 7702shield.sarif
```

## Rules (lite)

| Rule | Severity | What it catches |
| --- | --- | --- |
| S7702-L01 | error | Bridged **USDbC** `0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA` referenced without native Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` |
| S7702-L02 | error | EOA test via `extcodesize == 0`, `code.length == 0`, empty `getCode`, or `isContract()` (a delegated EOA has 23 bytes of code) |
| S7702-L03 | warning | `tx.origin == msg.sender` EOA / anti-contract check |
| S7702-L04 | warning | `wallet_sendCalls` with no ordinary-transaction fallback for wallets without atomic batching |
| S7702-L05 | warning | Payment replay lock keyed by transaction hash only, without `log_index` |
| S7702-L06 | warning | Delegation indicator parsed with a prefix other than `0xef0100` or a wrong length |

## Verified facts behind the rules

- **EIP-7702 delegation indicator** = `0xef0100 || address`: 3 + 20 = **23 bytes**. `EXTCODESIZE` of a delegated EOA returns 23. Delegating to `0x0000...0000` clears the account's code. An authorization with `chain_id = 0` is valid on every chain. ([EIP-7702](https://eips.ethereum.org/EIPS/eip-7702))
- **EIP-7702 and `tx.origin`**: the EIP notes that letting `tx.origin` run delegated code breaks the invariant that `msg.sender == tx.origin` means `msg.sender` is an EOA.
- **EIP-5792**: `wallet_sendCalls` takes `version: "2.0.0"`, a hex `chainId` (Base = `0x2105`), and `atomicRequired`. The wallet's `atomic.status` from `wallet_getCapabilities` is `supported`, `ready`, or `unsupported`; results come from `wallet_getCallsStatus`. ([EIP-5792](https://eips.ethereum.org/EIPS/eip-5792))
- **Base USDC**: native USDC is `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`; bridged USDbC is `0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA`. Payment verifiers must match `log.address` against native USDC.

## 7702Shield Vault (full 15-rule scanner + test harness)

The full 15-rule scanner, Base EIP-7702 / EIP-5792 TypeScript test harness and wallet compatibility matrix are in **7702Shield Vault** ($39 in Base USDC): [checkout](https://shield7702-checkout.revenue-agent-jw.workers.dev/). It is a collective unlock: every verified purchase counts as a backer, and at 10, 25 and 50 backers extra modules unlock for **all** holders. Live progress: [`/api/progress`](https://shield7702-checkout.revenue-agent-jw.workers.dev/api/progress).

## License

MIT
