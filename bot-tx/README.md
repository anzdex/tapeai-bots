# 查交易 (Tx Checker Bot)

工具类 bot:粘贴交易哈希(0x + 64 位十六进制),用大白话告诉你这笔交易
成功还是失败、在哪条链、金额多少、有哪些代币转账。

Paste a transaction hash and get a human-readable summary: status
(success / failed / pending), chain, time (UTC+8), from → to, native
value, gas fee, known method name, and ERC-20 token transfers decoded
from the receipt logs. Replies in 中文 / Bahasa Indonesia / English,
auto-detected from your message. `/help` and `/about` supported.

## Supported chains (verified live 2026-12-12)

All five public RPCs below were tested from the build machine with
`eth_blockNumber` plus a real transaction lookup from the latest block:

| Chain | Public RPC | Explorer |
|---|---|---|
| BNB Chain | `https://bsc-dataseed.binance.org` | bscscan.com |
| Ethereum | `https://ethereum-rpc.publicnode.com` | etherscan.io |
| Base | `https://base-rpc.publicnode.com` | basescan.org |
| Arbitrum | `https://arbitrum-one-rpc.publicnode.com` | arbiscan.io |
| X Layer | `https://rpc.xlayer.tech` | oklink.com/xlayer |

Known limitation: the Arbitrum public RPC currently refuses
`eth_getTransactionReceipt` ("Archive requests require a personal
token"), so for Arbitrum the bot shows chain/time/from/to/value and
honestly reports the status as unknown instead of guessing. All other
chains return full receipts, gas fees, and token transfers.

Queries run against all chains in parallel with a ~6s timeout each.
Rate limit: 10 requests per sender per 60 seconds. Replies are capped
at 2000 characters and at most 10 token transfers are listed.

## Privacy & safety

- Read-only: public RPCs only, no API key, no wallet connection, no signing.
- Message text and user hashes are never logged or written to disk.
  Token symbol/decimals metadata is cached in memory only.
- ⚠️ 任何 bot 都不会向你要助记词或私钥。(No bot will ever ask for your
  seed phrase or private key.)

## Run

Requires Node.js >= 22.12.

```sh
npm install   # installs tapetape-bot
node bot.mjs  # prints the invite link
```

## Test

Logic (`lib.mjs`) has zero external dependencies, so tests run without
installing anything:

```sh
node --test test.mjs   # or: npm test
```

## Files

- `bot.mjs` — thin SDK wiring (`tapetape-bot`) + rate limiter instance.
- `lib.mjs` — all logic: hash parsing, language detection, RPC lookup,
  ERC-20 Transfer decoding, trilingual formatting.
- `test.mjs` — unit tests (pure logic + mocked RPC).
- `avatar.png` — original 256×256 artwork (magnifier over chain links).
