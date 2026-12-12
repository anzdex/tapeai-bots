# TapeAI Bots — 查交易 & 防骗眼

Two free, read-only TapeTape bots built with the open-source
[tapetape-bot SDK](https://github.com/spongemochi/tapetape-bot-sdk)
for the TapeAI × SIMAN LABS Skill × Bot Creator Program.
中文 / English / Bahasa Indonesia, auto-detected from your message.

## 查交易 (Check a transaction) — `bot-tx/`

Paste a transaction hash, get a human-readable summary: status, chain,
time, sender → receiver, native value, gas fee, known method name, and
ERC-20 token transfers, with an explorer link. Searches BNB Chain,
Ethereum, Base, Arbitrum, and X Layer via public RPCs. Read-only: no
signing, no custody, no fees. Your hashes/messages are not stored.
Note: Arbitrum's public RPC restricts transaction receipts, so for that
chain the bot may only show basic info and says so honestly.

Add it in TapeTape:
https://i.tapetape.org/#a=key%3A0x7bac95999b97574d2e67b4e442e7e6d5eaf4491e%40relay1.taperelay.com%3A4246&n=%E6%9F%A5%E4%BA%A4%E6%98%93&t=b6TlCnQuVbAhkKATKMQzog

## 防骗眼 (Scam Eye) — `bot-scam/`

Paste a suspicious link, message, wallet address, or transaction calldata
and get a risk level (low / medium / high) with specific reasons and safe
next steps. Checks lookalike domains vs. official TapeAI/TapeTape domains,
seed-phrase/private-key requests (中文/English/Indonesia), urgency and
airdrop bait, unlimited `approve` / `setApprovalForAll(true)` calldata,
address checksum, and contract-vs-EOA via BNB Chain public RPC.
Heuristic only — it never declares anything "definitely safe". If you
paste something that looks like a seed phrase, it warns you and does not
store, repeat, or log it.

Add it in TapeTape:
https://i.tapetape.org/#a=key%3A0x7f091f3a542aa251fd67ac0a46bf23bfd78f202b%40relay1.taperelay.com%3A4246&n=%E9%98%B2%E9%AA%97%E7%9C%BC&t=6TlDfeHUjw5zPBTpiI4Rng

## Safety

- No bot will ever ask for your seed phrase or private key. 任何 bot 都不会向你要助记词或私钥。
- These bots cannot move your money: no signing, no transfers, no custody.
- They only reply to people who message them; no broadcast spam.
- User messages are not stored or forwarded.

## Run your own

Requires Node.js >= 22.12.

```bash
cd bot-tx   # or bot-scam
npm install --omit=dev
node bot.mjs
```

The first start creates the bot identity in `.data/` — that folder contains
a private key: never commit or share it. Tests: `npm test` in each folder.

## License

MIT
