// 查交易 — thin SDK wiring only. All logic lives in lib.mjs.
// Never logs message text or user hashes.
import { createBot } from 'tapetape-bot';
import { handleMessage, RateLimiter, WELCOME } from './lib.mjs';

const limiter = new RateLimiter(10, 60_000);

const bot = await createBot({
  name: '查交易',
  dataDir: '.data',
  bio: '粘贴交易哈希，秒查状态、金额与代币转账。BNB Chain / Ethereum / Base / Arbitrum / X Layer。Paste a tx hash to check its status, value, and token transfers.',
  avatar: 'avatar.png',
});

bot.onFriend((to) => bot.sendText(to, WELCOME));

bot.onText(async (msg) => {
  try {
    const reply = await handleMessage(msg.text, msg.from, { limiter });
    await msg.reply(reply);
  } catch {
    // Generic fallback; do not log the message or the error payload.
    await msg.reply('⚠️ 查询出错，请稍后再试。 / Lookup failed, please try again later.');
  }
});

console.log(bot.inviteLink);
await bot.start();
