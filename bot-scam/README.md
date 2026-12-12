# 防骗眼 (Scam Eye)

启发式防骗检查 bot（TapeAI 工具类）。把可疑的链接、消息、0x 地址或交易
calldata 发给它，它给出风险等级（低/中/高）+ 具体原因 + 安全下一步。
支持中文 / English / Bahasa Indonesia 自动识别。

Heuristic anti-scam checker bot. Send a suspicious link, message, 0x
address, or transaction calldata; get a low/medium/high risk rating with
specific reasons and safer next steps. Auto-detects 中文 / English /
Bahasa Indonesia.

Bot pemeriksa anti-penipuan heuristik. Kirim link, pesan, alamat 0x, atau
calldata yang mencurigakan; dapatkan tingkat risiko rendah/sedang/tinggi
beserta alasan spesifik dan langkah aman berikutnya.

> ⚠️ 任何 bot 都不会向你要助记词或私钥。
> No bot will ever ask for your seed phrase or private key.
> Bot mana pun tidak akan meminta frasa seed atau kunci pribadimu.

## 检查内容 / What it checks

- **仿冒域名**：官方域名只有 `tapeai.net`、`tapeai.store`、`tapetape.org`、
  `taperelay.com`（含子域名）；含有 tapeai/tapetape/taperelay/tapeout 但不是
  官方域名的、punycode（xn--）、IP 主机、短链接（bit.ly 等）都会被标记。
- **索要秘密**：三语识别「发送/输入/验证助记词/私钥/密码」类话术，以及自称
  客服要求转账/验证钱包。
- **催促/空投诱饵**：限时、立即领取、claim now、klaim sekarang 等，与链接
  组合时风险更高。
- **授权 calldata**：`approve` 无限额度（≥2^200）与 `setApprovalForAll(true)`
  标高风险；有限授权/撤销/transfer 给出解码说明。
- **地址**：EIP-55 校验和（纯 JS Keccak-256 实现，无依赖）；通过 BNB Chain
  公共 RPC `eth_getCode` 区分合约与普通钱包（连不上时会如实说明）。
- **助记词误发**：像 12/15/18/21/24 词助记词的内容会触发三语紧急警告，
  且绝不复述、不记录原文。

评分：每项发现加权求和，0–14 低，15–39 中，≥40 高。

## 局限 / Limits

这只是启发式检查，不是保证：没查出问题不等于安全，新骗局、被盗的官方账号、
合约内部逻辑都不在检查范围内。拿不准就不要点、不要签、不要转。

Heuristic only — no finding does not mean safe. It cannot see new scam
patterns, compromised official accounts, or contract internals.

Hanya heuristik — tidak ada temuan bukan berarti aman.

## 运行 / Run

```bash
npm install   # installs tapetape-bot SDK
npm start     # node bot.mjs — prints invite link
npm test      # unit tests for lib.mjs (no install needed; includes a live BSC RPC check)
```

- `lib.mjs` — 纯逻辑（无外部依赖，Node 内置 fetch），可独立测试。
- `bot.mjs` — SDK 接线 + 每用户 10 条/60 秒限流；不记录消息内容。
- Node ≥ 22.12。
