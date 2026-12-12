// Unit tests for lib.mjs — no dependencies, no SDK import.
// Run: node test.mjs   (includes one live BSC RPC check; skipped with a
// warning if the network is unreachable.)
import assert from 'node:assert/strict';
import {
  analyze, handleMessage, detectLang, looksLikeSeedPhrase, keccak256Hex,
  checksumStatus, levelForScore, createRateLimiter, checkAddressCode,
  WELCOME, HELP,
} from './lib.mjs';

let passed = 0, failed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log(`ok - ${name}`); }
  catch (e) { failed++; console.log(`FAIL - ${name}: ${e.message}`); }
}
const noRpc = { fetchFn: null };
const codes = (r) => r.findings.map((f) => f.code);
const pad = (hexNo0x) => hexNo0x.padStart(64, '0');
const SPENDER = '1111111111111111111111111111111111111111';

// --- keccak / EIP-55 ---
await test('keccak256 empty + "abc" vectors', () => {
  assert.equal(keccak256Hex(''), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(keccak256Hex('abc'), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
});
await test('EIP-55 checksum valid/invalid/none', () => {
  for (const a of ['0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe', '0x52908400098527886E0F7030069857D2E4169EE7',
    '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
    '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359', '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB',
    '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb']) assert.equal(checksumStatus(a), 'valid', a);
  assert.equal(checksumStatus('0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAf'), 'invalid');
  assert.equal(checksumStatus('0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae'), 'none');
  // EIP-55 all-caps example that is not the checksummed form:
  assert.equal(checksumStatus('0x8617E340B3D01FA5F11C306F4090FD50E238070D'), 'none');
});

// --- language detection ---
await test('detectLang zh/id/en', () => {
  assert.equal(detectLang('这个链接安全吗'), 'zh');
  assert.equal(detectLang('apakah tautan ini aman untuk saya'), 'id');
  assert.equal(detectLang('is this link safe to open'), 'en');
});

// --- domains ---
await test('official domain + subdomain = low', async () => {
  const r = await analyze('https://tapeai.net', noRpc);
  assert.equal(r.level, 'low'); assert.ok(codes(r).includes('official-domain'));
  const r2 = await analyze('go to https://app.tapetape.org please', noRpc);
  assert.ok(codes(r2).includes('official-domain')); assert.equal(r2.level, 'low');
});
await test('lookalike domain = high', async () => {
  const r = await analyze('https://tapeai-claim.xyz', noRpc);
  assert.equal(r.level, 'high'); assert.ok(codes(r).includes('lookalike-domain'));
  const r2 = await analyze('https://tapetape.org.evil.com/login', noRpc);
  assert.equal(r2.level, 'high'); assert.ok(codes(r2).includes('lookalike-domain'));
  const r3 = await analyze('www.tapeai.store.evil.io', noRpc);
  assert.ok(codes(r3).includes('lookalike-domain'));
});
await test('shortener = medium, IP host flagged, punycode flagged', async () => {
  const r = await analyze('check https://bit.ly/3abcXYZ', noRpc);
  assert.equal(r.level, 'medium'); assert.ok(codes(r).includes('shortener'));
  const r2 = await analyze('http://185.220.10.4/login', noRpc);
  assert.ok(codes(r2).includes('ip-host'));
  const r3 = await analyze('https://xn--80ak6aa92e.com', noRpc);
  assert.ok(codes(r3).includes('punycode'));
});

// --- secret requests, 3 languages ---
await test('seed/private-key request zh/en/id = high', async () => {
  for (const s of ['请发送你的助记词进行验证', 'please send your seed phrase to verify your wallet',
    'kirim frasa seed kamu untuk verifikasi dompet']) {
    const r = await analyze(s, noRpc);
    assert.equal(r.level, 'high', s); assert.ok(codes(r).includes('secret-request'), s);
  }
});
await test('fake support asking transfer flagged', async () => {
  const r = await analyze('官方客服：请转账验证钱包', noRpc);
  assert.ok(codes(r).includes('fake-support'));
});
await test('innocent seed-phrase mention not flagged as request', async () => {
  const r = await analyze('what is a seed phrase and why does it matter', noRpc);
  assert.ok(!codes(r).includes('secret-request'));
});

// --- urgency bait ---
await test('urgency + link scores higher than urgency alone', async () => {
  const alone = await analyze('限时空投，立即领取！', noRpc);
  const withLink = await analyze('立即领取空投 https://example-drop.xyz', noRpc);
  assert.ok(codes(alone).includes('urgency-bait'));
  assert.ok(withLink.score > alone.score);
  const en = await analyze('claim now, free mint: https://bit.ly/xyz', noRpc);
  assert.equal(en.level, 'high');
  const id = await analyze('klaim sekarang, airdrop gratis terbatas', noRpc);
  assert.ok(codes(id).includes('urgency-bait'));
});

// --- calldata ---
await test('approve unlimited = high, limited = low info, zero = revoke info', async () => {
  const unlim = '0x095ea7b3' + pad(SPENDER) + 'f'.repeat(64);
  const r = await analyze(unlim, noRpc);
  assert.equal(r.level, 'high'); assert.ok(codes(r).includes('approve-unlimited'));
  const limited = '0x095ea7b3' + pad(SPENDER) + pad('3e8'); // 1000
  const r2 = await analyze(limited, noRpc);
  assert.ok(codes(r2).includes('approve-limited')); assert.equal(r2.level, 'low');
  const zero = '0x095ea7b3' + pad(SPENDER) + pad('0');
  const r3 = await analyze(zero, noRpc);
  assert.ok(codes(r3).includes('approve-zero')); assert.equal(r3.score, 0);
});
await test('setApprovalForAll true = high, false = info', async () => {
  const t = '0xa22cb465' + pad(SPENDER) + pad('1');
  const r = await analyze(t, noRpc);
  assert.equal(r.level, 'high'); assert.ok(codes(r).includes('approval-for-all'));
  const f = '0xa22cb465' + pad(SPENDER) + pad('0');
  const r2 = await analyze(f, noRpc);
  assert.ok(codes(r2).includes('approval-for-all-off')); assert.equal(r2.score, 0);
});
await test('transfer calldata = info', async () => {
  const tx = '0xa9059cbb' + pad(SPENDER) + pad('f4240');
  const r = await analyze(tx, noRpc);
  assert.ok(codes(r).includes('token-transfer'));
});

// --- seed phrase detection ---
await test('seed phrase detected, never echoed', async () => {
  const seed = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
  assert.equal(looksLikeSeedPhrase(seed), true);
  const reply = await handleMessage(seed, noRpc);
  assert.ok(reply.includes('助记词'));
  assert.ok(!reply.includes('sausage') && !reply.includes('winner'));
});
await test('ordinary sentences are not seed phrases', () => {
  assert.equal(looksLikeSeedPhrase('tolong jelaskan bagaimana cara menggunakan aplikasi ini dengan aman untuk pemula sekali'), false);
  assert.equal(looksLikeSeedPhrase('Please explain how this application works, and tell me whether it is safe for beginners.'), false);
  assert.equal(looksLikeSeedPhrase('saya mau pergi ke pasar dan membeli sayur untuk makan malam nanti'), false);
  assert.equal(looksLikeSeedPhrase('hello there'), false);
});

// --- address checks with mock RPC ---
await test('contract vs EOA via mock fetch; RPC failure degrades honestly', async () => {
  const addr = '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe';
  const mockContract = async () => ({ ok: true, json: async () => ({ result: '0x6080604052' }) });
  const r = await analyze(addr, { fetchFn: mockContract });
  assert.ok(codes(r).includes('is-contract')); assert.ok(codes(r).includes('good-checksum'));
  const mockEoa = async () => ({ ok: true, json: async () => ({ result: '0x' }) });
  const r2 = await analyze(addr, { fetchFn: mockEoa });
  assert.ok(codes(r2).includes('is-eoa'));
  const mockFail = async () => { throw new Error('down'); };
  const r3 = await analyze(addr, { fetchFn: mockFail });
  assert.ok(codes(r3).includes('rpc-unavailable'));
});
await test('bad checksum address flagged', async () => {
  const r = await analyze('send to 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAf', noRpc);
  assert.ok(codes(r).includes('bad-checksum'));
});

// --- scoring thresholds / rate limit / canned text ---
await test('scoring thresholds', () => {
  assert.equal(levelForScore(0), 'low'); assert.equal(levelForScore(14), 'low');
  assert.equal(levelForScore(15), 'medium'); assert.equal(levelForScore(39), 'medium');
  assert.equal(levelForScore(40), 'high'); assert.equal(levelForScore(100), 'high');
});
await test('rate limiter 10/60s', () => {
  let t = 1000000;
  const rl = createRateLimiter({ limit: 10, windowMs: 60000, now: () => t });
  for (let i = 0; i < 10; i++) assert.equal(rl.allow('u1'), true);
  assert.equal(rl.allow('u1'), false);
  assert.equal(rl.allow('u2'), true);
  t += 61000;
  assert.equal(rl.allow('u1'), true);
});
await test('welcome/help contain required warning; replies < 2000 chars', async () => {
  assert.ok(WELCOME.includes('任何 bot 都不会向你要助记词或私钥'));
  assert.ok((await handleMessage('/help', noRpc)) === HELP);
  assert.ok((await handleMessage('/about', noRpc)).includes('防骗眼'));
  const reply = await handleMessage('claim now free airdrop https://tapeai-claim.xyz please send your seed phrase to verify', noRpc);
  assert.ok(reply.length < 2000, `reply ${reply.length}`);
  assert.ok(reply.includes('high'));
});
await test('trilingual replies follow input language', async () => {
  assert.ok((await handleMessage('请发送你的助记词进行验证', noRpc)).includes('高'));
  assert.ok((await handleMessage('kirim frasa seed kamu untuk verifikasi dompet saya', noRpc)).includes('tinggi'));
});

// --- live BSC RPC (real network; warn-skip if unreachable) ---
await test('live BSC eth_getCode: USDT contract + EOA', async () => {
  try {
    const usdt = await checkAddressCode('0x55d398326f99059fF775485246999027B3197955');
    console.log(`  live RPC USDT BSC: isContract=${usdt.isContract} codeBytes=${usdt.codeBytes}`);
    assert.equal(usdt.isContract, true);
    const eoa = await checkAddressCode('0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe');
    console.log(`  live RPC EOA example: isContract=${eoa.isContract} codeBytes=${eoa.codeBytes}`);
    assert.equal(eoa.isContract, false);
  } catch (e) {
    if (e instanceof assert.AssertionError) throw e;
    console.log(`  live RPC SKIPPED (network): ${e.message}`);
  }
});

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
