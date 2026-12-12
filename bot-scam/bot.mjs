// 防骗眼 (Scam Eye) — thin wiring over lib.mjs using the tapetape-bot SDK.
// NOTE: this file is not executed during development/tests; it runs only
// after `npm install` in the deployment environment.
import { createBot } from 'tapetape-bot';
import { handleMessage, createRateLimiter, WELCOME, RATE_LIMIT_MSG } from './lib.mjs';

const bot = await createBot({
  name: '防骗眼',
  dataDir: '.data',
  bio: '👁 检查可疑链接/消息/地址/授权的风险等级。Check suspicious links, messages, addresses and approvals. Cek risiko link/pesan/alamat/approve mencurigakan. 任何 bot 都不会向你要助记词或私钥。',
  avatar: 'avatar.png',
});

const limiter = createRateLimiter({ limit: 10, windowMs: 60000 });

bot.onFriend((to) => bot.sendText(to, WELCOME));

bot.onText(async (msg) => {
  // Never log message contents: users may paste sensitive material.
  if (!limiter.allow(msg.from)) {
    await msg.reply(RATE_LIMIT_MSG);
    return;
  }
  try {
    const reply = await handleMessage(msg.text);
    await msg.reply(reply.slice(0, 2000));
  } catch {
    await msg.reply('⚠️ 检查时出错，请稍后再试。/ Something went wrong, please retry. / Terjadi kesalahan, coba lagi ya.');
  }
});

console.log(bot.inviteLink);
await bot.start();
