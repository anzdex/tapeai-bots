// Unit tests for lib.mjs — pure logic + mocked RPC. No network, no SDK.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  TRANSFER_TOPIC, EXAMPLE_HASH, extractHash, isValidHash, detectLang,
  shortenAddress, formatUnits, decodeTransferLog, methodName,
  RateLimiter, lookupTx, formatTxReply, handleMessage, WELCOME, helpText,
} from './lib.mjs';

const HASH = '0x' + 'ab'.repeat(32);

test('extractHash: bare, embedded, uppercase', () => {
  assert.equal(extractHash(HASH), HASH);
  assert.equal(extractHash(`cek ini ${HASH} tolong`), HASH);
  assert.equal(extractHash('0x' + 'AB'.repeat(32)), HASH);
});

test('extractHash: rejects short/long/non-hex', () => {
  assert.equal(extractHash('0x1234'), null);
  assert.equal(extractHash('0x' + 'ab'.repeat(33)), null); // 66 hex chars
  assert.equal(extractHash('hello'), null);
  assert.equal(extractHash(''), null);
  assert.equal(extractHash(null), null);
});

test('isValidHash', () => {
  assert.equal(isValidHash(HASH), true);
  assert.equal(isValidHash('ab'.repeat(32)), false);
  assert.equal(isValidHash(HASH + 'cd'), false);
});

test('detectLang: zh / id / en / none', () => {
  assert.equal(detectLang('帮我查一下这笔交易'), 'zh');
  assert.equal(detectLang('tolong cek transaksi ini'), 'id');
  assert.equal(detectLang('please check this transaction'), 'en');
  assert.equal(detectLang(HASH), null);
  assert.equal(detectLang('/help'), 'en');
});

test('shortenAddress', () => {
  assert.equal(
    shortenAddress('0x1234567890abcdef1234567890abcdef12345678'),
    '0x1234…5678',
  );
});

test('formatUnits', () => {
  assert.equal(formatUnits(1500000n, 6), '1.5');
  assert.equal(formatUnits(1000000n, 6), '1');
  assert.equal(formatUnits(0n, 18), '0');
  assert.equal(formatUnits(1234567890123456789n, 18), '1.2345678901');
  assert.equal(formatUnits(1n, 18), '<0.0000000001');
  assert.equal(formatUnits(500000000000000000n, 18), '0.5');
});

const FROM = '1111111111111111111111111111111111111111';
const TO = '2222222222222222222222222222222222222222';
const transferLog = {
  address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  topics: [
    TRANSFER_TOPIC,
    '0x' + '0'.repeat(24) + FROM,
    '0x' + '0'.repeat(24) + TO,
  ],
  data: '0x' + (2500000n).toString(16).padStart(64, '0'),
};

test('decodeTransferLog: ERC-20 fixture', () => {
  const t = decodeTransferLog(transferLog);
  assert.equal(t.from, '0x' + FROM);
  assert.equal(t.to, '0x' + TO);
  assert.equal(t.value, 2500000n);
  assert.equal(t.token, '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48');
});

test('decodeTransferLog: rejects ERC-721 (4 topics) and other events', () => {
  assert.equal(decodeTransferLog({ ...transferLog, topics: [...transferLog.topics, '0x' + '0'.repeat(64)] }), null);
  assert.equal(decodeTransferLog({ ...transferLog, topics: ['0x' + 'f'.repeat(64), ...transferLog.topics.slice(1)] }), null);
  assert.equal(decodeTransferLog(null), null);
});

test('methodName: known selectors only', () => {
  assert.equal(methodName('0xa9059cbb' + '0'.repeat(128)), 'transfer');
  assert.equal(methodName('0x095ea7b3' + '0'.repeat(128)), 'approve');
  assert.equal(methodName('0x38ed1739' + '0'.repeat(64)), 'swapExactTokensForTokens');
  assert.equal(methodName('0xdeadbeef' + '0'.repeat(64)), null);
  assert.equal(methodName('0x'), null);
  assert.equal(methodName(undefined), null);
});

test('RateLimiter: 10 per 60s per sender', () => {
  const rl = new RateLimiter(10, 60_000);
  for (let i = 0; i < 10; i++) assert.equal(rl.allow('a', 1000 + i), true);
  assert.equal(rl.allow('a', 2000), false);
  assert.equal(rl.allow('b', 2000), true); // other sender unaffected
  assert.equal(rl.allow('a', 1000 + 60_001), true); // window passed
});

// --- mocked RPC lookup ---
function mockFetch(routes) {
  return async (url, opts) => {
    const { method, params } = JSON.parse(opts.body);
    const key = `${url}|${method}|${params?.[0]?.data ?? ''}`;
    const result = routes[key] ?? routes[`${url}|${method}`] ?? null;
    return { json: async () => ({ jsonrpc: '2.0', id: 1, result }) };
  };
}

const abiString = (s) => {
  const bytes = Buffer.from(s, 'utf8');
  return '0x' + (32n).toString(16).padStart(64, '0')
    + BigInt(bytes.length).toString(16).padStart(64, '0')
    + bytes.toString('hex').padEnd(64, '0');
};

test('lookupTx + formatTxReply with mocked RPC (success + ERC-20)', async () => {
  const chain = {
    id: 'mock', name: 'MockChain', symbol: 'MCK',
    rpc: 'https://mock.invalid', explorer: 'https://mock.invalid/tx/',
  };
  const fetchImpl = mockFetch({
    'https://mock.invalid|eth_getTransactionByHash': {
      hash: HASH, from: '0x' + FROM, to: '0x' + TO,
      value: '0x' + (500000000000000000n).toString(16),
      input: '0xa9059cbb' + '0'.repeat(128),
      blockNumber: '0x10', gasPrice: '0x3b9aca00',
    },
    'https://mock.invalid|eth_getTransactionReceipt': {
      status: '0x1', gasUsed: '0x5208', effectiveGasPrice: '0x3b9aca00',
      logs: [transferLog],
    },
    'https://mock.invalid|eth_getBlockByNumber': { timestamp: '0x6750c000' },
    'https://mock.invalid|eth_call|0x95d89b41': abiString('USDC'),
    'https://mock.invalid|eth_call|0x313ce567': '0x' + (6n).toString(16).padStart(64, '0'),
  });
  const { found, rpcErrors } = await lookupTx(HASH, { chains: [chain], fetchImpl });
  assert.equal(rpcErrors, 0);
  assert.ok(found);
  assert.equal(found.transfers.length, 1);
  assert.equal(found.transfers[0].symbol, 'USDC');
  assert.equal(found.transfers[0].decimals, 6);

  const zh = formatTxReply(found, 'zh');
  assert.match(zh, /交易成功/);
  assert.match(zh, /0\.5 MCK/);
  assert.match(zh, /2\.5 USDC/);
  assert.match(zh, /transfer/);
  assert.match(zh, /\(UTC\+8\)/);
  assert.ok(zh.length < 2000);

  const id = formatTxReply(found, 'id');
  assert.match(id, /Transaksi berhasil/);
  assert.match(id, /Biaya gas/);
});

test('lookupTx: not found anywhere', async () => {
  const chain = { id: 'm', name: 'M', symbol: 'M', rpc: 'https://mock.invalid', explorer: 'x' };
  const { found, rpcErrors } = await lookupTx(HASH, { chains: [chain], fetchImpl: mockFetch({}) });
  assert.equal(found, null);
  assert.equal(rpcErrors, 0);
});

test('formatTxReply: pending and failed', () => {
  const base = {
    chain: { name: 'Base', symbol: 'ETH', explorer: 'https://basescan.org/tx/' },
    tx: { hash: HASH, from: '0x' + FROM, to: '0x' + TO, value: '0x0', input: '0x', blockNumber: null },
    receipt: null, blockTimestamp: null, transfers: [],
  };
  assert.match(formatTxReply(base, 'en'), /Pending/);
  const failed = {
    ...base,
    tx: { ...base.tx, blockNumber: '0x1' },
    receipt: { status: '0x0', gasUsed: '0x5208', effectiveGasPrice: '0x1', logs: [] },
  };
  assert.match(formatTxReply(failed, 'en'), /failed/);
});

test('handleMessage: help/about/invalid/rate-limit, welcome warning', async () => {
  const limiter = new RateLimiter(10, 60_000);
  assert.match(await handleMessage('/help', 'u1', { limiter }), new RegExp(EXAMPLE_HASH));
  assert.match(await handleMessage('tolong /help', 'u1', { limiter }), /Cara pakai/);
  assert.match(await handleMessage('/about', 'u1', { limiter }), /任何 bot 都不会向你要助记词或私钥/);
  assert.match(await handleMessage('halo apa kabar', 'u1', { limiter }), /Hash transaksi yang valid tidak ditemukan/);
  assert.match(WELCOME, /任何 bot 都不会向你要助记词或私钥/);
  assert.match(helpText(null), /用法/);
  assert.match(helpText(null), /How to use/);

  const tight = new RateLimiter(2, 60_000);
  await handleMessage('/help', 'u2', { limiter: tight });
  await handleMessage('/help', 'u2', { limiter: tight });
  assert.match(await handleMessage('/help', 'u2', { limiter: tight }), /Too many requests|太频繁/);
});

test('handleMessage: not-found via injected lookup', async () => {
  const reply = await handleMessage(`cek ${HASH}`, 'u3', {
    limiter: new RateLimiter(),
    lookup: async () => ({ found: null, rpcErrors: 0 }),
  });
  assert.match(reply, /tidak ditemukan/);
});
