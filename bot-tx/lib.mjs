// 查交易 — pure logic + public-RPC lookup. No external dependencies.
// Privacy: this module never logs or persists message text or hashes.
// Token metadata is cached in memory only.

export const CHAINS = [
  { id: 'bnb', name: 'BNB Chain', symbol: 'BNB', rpc: 'https://bsc-dataseed.binance.org', explorer: 'https://bscscan.com/tx/' },
  { id: 'ethereum', name: 'Ethereum', symbol: 'ETH', rpc: 'https://ethereum-rpc.publicnode.com', explorer: 'https://etherscan.io/tx/' },
  { id: 'base', name: 'Base', symbol: 'ETH', rpc: 'https://base-rpc.publicnode.com', explorer: 'https://basescan.org/tx/' },
  { id: 'arbitrum', name: 'Arbitrum', symbol: 'ETH', rpc: 'https://arbitrum-one-rpc.publicnode.com', explorer: 'https://arbiscan.io/tx/' },
  { id: 'xlayer', name: 'X Layer', symbol: 'OKB', rpc: 'https://rpc.xlayer.tech', explorer: 'https://www.oklink.com/xlayer/tx/' },
];

// keccak256("Transfer(address,address,uint256)") — verified empirically
// 2026-12-12 from live receipts on Ethereum and Base (topics[0] of token
// transfer logs), not from memory.
export const TRANSFER_TOPIC =
  '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

// A real Ethereum transaction with a token transfer, verified live
// 2026-12-12, so users can try the bot immediately from /help.
export const EXAMPLE_HASH =
  '0xc8ca550c9992a7fa1df0a701ecbc6d1af5f61807b5e897edf71d646e0184a28d';

const METHOD_NAMES = {
  '0xa9059cbb': 'transfer',
  '0x095ea7b3': 'approve',
  '0x23b872dd': 'transferFrom',
  '0x38ed1739': 'swapExactTokensForTokens',
  '0x1249c58b': 'mint',
  '0xa0712d68': 'mint',
  '0xd0e30db0': 'deposit',
  '0x2e1a7d4d': 'withdraw',
  '0xac9650d8': 'multicall',
  '0xa22cb465': 'setApprovalForAll',
  '0x42842e0e': 'safeTransferFrom',
  '0xb88d4fde': 'safeTransferFrom',
};

export function methodName(input) {
  if (typeof input !== 'string' || input.length < 10) return null;
  return METHOD_NAMES[input.slice(0, 10).toLowerCase()] ?? null;
}

const HASH_RE = /0x[0-9a-fA-F]{64}(?![0-9a-fA-F])/;

export function extractHash(text) {
  if (typeof text !== 'string') return null;
  const m = text.match(HASH_RE);
  return m ? m[0].toLowerCase() : null;
}

export function isValidHash(s) {
  return typeof s === 'string' && /^0x[0-9a-fA-F]{64}$/.test(s);
}

const ID_WORDS = [
  'tolong', 'cek', 'apa', 'ini', 'transaksi', 'halo', 'hai', 'bantu',
  'lihat', 'status', 'gimana', 'bagaimana', 'kenapa', 'sudah', 'belum',
  'masuk', 'kirim', 'dompet', 'tolonglah', 'mohon', 'terima', 'kasih',
];

// Returns 'zh' | 'id' | 'en' | null (no signal).
export function detectLang(text) {
  if (typeof text !== 'string') return null;
  if (/[\u4e00-\u9fff]/.test(text)) return 'zh';
  const words = text.toLowerCase().split(/[^a-z]+/);
  if (words.some((w) => ID_WORDS.includes(w))) return 'id';
  if (/[a-zA-Z]/.test(text.replace(HASH_RE, ''))) return 'en';
  return null;
}

export function shortenAddress(addr) {
  if (typeof addr !== 'string' || addr.length < 12) return String(addr ?? '');
  return `${addr.slice(0, 6)}…${addr.slice(-4)}`;
}

// Format a BigInt amount with the given decimals, trimming trailing zeros.
// Shows at most 10 fractional digits; tiny non-zero amounts stay visible.
export function formatUnits(value, decimals) {
  const v = BigInt(value);
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  let frac = (abs % base).toString().padStart(decimals, '0');
  frac = frac.slice(0, 10).replace(/0+$/, '');
  if (whole === 0n && frac === '' && abs > 0n) {
    return `${neg ? '-' : ''}<0.0000000001`;
  }
  return `${neg ? '-' : ''}${whole.toString()}${frac ? '.' + frac : ''}`;
}

// Decode an ERC-20 Transfer log. Returns null for anything else
// (including ERC-721 Transfer, which has 4 topics).
export function decodeTransferLog(log) {
  if (!log || !Array.isArray(log.topics) || log.topics.length !== 3) return null;
  if (log.topics[0]?.toLowerCase() !== TRANSFER_TOPIC) return null;
  const from = '0x' + log.topics[1].slice(-40).toLowerCase();
  const to = '0x' + log.topics[2].slice(-40).toLowerCase();
  let value;
  try {
    value = BigInt(log.data ?? '0x0');
  } catch {
    return null;
  }
  return { token: (log.address ?? '').toLowerCase(), from, to, value };
}

export class RateLimiter {
  constructor(max = 10, windowMs = 60_000) {
    this.max = max;
    this.windowMs = windowMs;
    this.hits = new Map(); // senderId -> timestamps[] (memory only)
  }
  allow(senderId, now = Date.now()) {
    const cutoff = now - this.windowMs;
    const arr = (this.hits.get(senderId) ?? []).filter((t) => t > cutoff);
    if (arr.length >= this.max) {
      this.hits.set(senderId, arr);
      return false;
    }
    arr.push(now);
    this.hits.set(senderId, arr);
    if (this.hits.size > 5000) {
      for (const [k, v] of this.hits) {
        if (!v.some((t) => t > cutoff)) this.hits.delete(k);
      }
    }
    return true;
  }
}

async function rpcCall(url, method, params, timeoutMs, fetchImpl) {
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const json = await res.json();
  if (json.error) throw new Error(json.error.message ?? 'RPC error');
  return json.result;
}

const tokenMetaCache = new Map(); // `${chainId}:${address}` -> {symbol, decimals} | null

function decodeSymbol(result) {
  if (typeof result !== 'string' || result === '0x') return null;
  const hex = result.slice(2);
  try {
    if (hex.length >= 128) {
      // ABI-encoded string: offset(32) + length(32) + bytes
      const len = Number(BigInt('0x' + hex.slice(64, 128)));
      if (len > 0 && len <= 64) {
        const bytes = hex.slice(128, 128 + len * 2);
        const s = Buffer.from(bytes, 'hex').toString('utf8').trim();
        if (s) return s;
      }
    }
    if (hex.length === 64) {
      // bytes32 symbol (old tokens)
      const s = Buffer.from(hex, 'hex').toString('utf8').replace(/\0+$/, '').trim();
      if (s) return s;
    }
  } catch { /* fall through */ }
  return null;
}

async function tokenMeta(chain, address, timeoutMs, fetchImpl) {
  const key = `${chain.id}:${address}`;
  if (tokenMetaCache.has(key)) return tokenMetaCache.get(key);
  let meta = null;
  try {
    const [symRes, decRes] = await Promise.all([
      rpcCall(chain.rpc, 'eth_call', [{ to: address, data: '0x95d89b41' }, 'latest'], timeoutMs, fetchImpl),
      rpcCall(chain.rpc, 'eth_call', [{ to: address, data: '0x313ce567' }, 'latest'], timeoutMs, fetchImpl),
    ]);
    const symbol = decodeSymbol(symRes);
    const decimals = decRes && decRes !== '0x' ? Number(BigInt(decRes)) : null;
    if (symbol && decimals !== null && decimals >= 0 && decimals <= 36) {
      meta = { symbol, decimals };
    }
  } catch { /* metadata is best-effort */ }
  tokenMetaCache.set(key, meta);
  return meta;
}

// Look a hash up on every chain in parallel.
// Returns { found: {...} | null, rpcErrors: number }
export async function lookupTx(hash, {
  chains = CHAINS,
  timeoutMs = 6000,
  fetchImpl = fetch,
} = {}) {
  let rpcErrors = 0;
  const attempts = chains.map(async (chain) => {
    let tx;
    try {
      tx = await rpcCall(chain.rpc, 'eth_getTransactionByHash', [hash], timeoutMs, fetchImpl);
    } catch {
      rpcErrors++;
      return null;
    }
    if (!tx) return null;

    let receipt = null;
    let receiptUnavailable = false;
    try {
      receipt = await rpcCall(chain.rpc, 'eth_getTransactionReceipt', [hash], timeoutMs, fetchImpl);
    } catch {
      receiptUnavailable = true; // e.g. public RPC refuses receipt; stay honest
    }

    let blockTimestamp = null;
    if (tx.blockNumber) {
      try {
        const block = await rpcCall(
          chain.rpc, 'eth_getBlockByNumber', [tx.blockNumber, false], timeoutMs, fetchImpl,
        );
        if (block?.timestamp) blockTimestamp = Number(BigInt(block.timestamp));
      } catch { /* time is best-effort */ }
    }

    const transfers = [];
    for (const log of receipt?.logs ?? []) {
      const t = decodeTransferLog(log);
      if (t) transfers.push(t);
    }
    await Promise.all(transfers.map(async (t) => {
      const meta = await tokenMeta(chain, t.token, timeoutMs, fetchImpl);
      t.symbol = meta?.symbol ?? null;
      t.decimals = meta?.decimals ?? null;
    }));

    return { chain, tx, receipt, receiptUnavailable, blockTimestamp, transfers };
  });

  const results = await Promise.all(attempts);
  return { found: results.find(Boolean) ?? null, rpcErrors };
}

function formatTimeUtc8(unixSeconds) {
  const d = new Date((unixSeconds + 8 * 3600) * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ` +
    `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} (UTC+8)`;
}

const L = {
  zh: {
    success: '✅ 交易成功', failed: '❌ 交易失败', pending: '⏳ 待确认（pending）',
    minedNoReceipt: '⛏️ 已上链（回执暂不可用，状态未知）',
    chain: '链', time: '时间', from: '发送方', to: '接收方', contractCreation: '创建合约',
    value: '金额', gasFee: 'Gas 手续费', method: '方法', transfers: '代币转账',
    moreTransfers: (n) => `…还有 ${n} 笔转账未显示`, detail: '详情',
  },
  id: {
    success: '✅ Transaksi berhasil', failed: '❌ Transaksi gagal', pending: '⏳ Menunggu konfirmasi (pending)',
    minedNoReceipt: '⛏️ Sudah masuk blok (receipt tidak tersedia, status belum diketahui)',
    chain: 'Chain', time: 'Waktu', from: 'Dari', to: 'Ke', contractCreation: 'Pembuatan kontrak',
    value: 'Nilai', gasFee: 'Biaya gas', method: 'Method', transfers: 'Transfer token',
    moreTransfers: (n) => `…dan ${n} transfer lagi tidak ditampilkan`, detail: 'Detail',
  },
  en: {
    success: '✅ Transaction succeeded', failed: '❌ Transaction failed', pending: '⏳ Pending',
    minedNoReceipt: '⛏️ Mined (receipt unavailable, status unknown)',
    chain: 'Chain', time: 'Time', from: 'From', to: 'To', contractCreation: 'Contract creation',
    value: 'Value', gasFee: 'Gas fee', method: 'Method', transfers: 'Token transfers',
    moreTransfers: (n) => `…and ${n} more transfers not shown`, detail: 'Details',
  },
};

export function formatTxReply(result, lang = 'zh') {
  const t = L[lang] ?? L.zh;
  const { chain, tx, receipt, blockTimestamp, transfers } = result;

  let status;
  if (receipt) status = receipt.status === '0x1' ? t.success : t.failed;
  else if (tx.blockNumber) status = t.minedNoReceipt;
  else status = t.pending;

  const lines = [status, `${t.chain}: ${chain.name}`];
  if (blockTimestamp) lines.push(`${t.time}: ${formatTimeUtc8(blockTimestamp)}`);
  lines.push(`${t.from}: ${shortenAddress(tx.from)}`);
  lines.push(`${t.to}: ${tx.to ? shortenAddress(tx.to) : t.contractCreation}`);
  lines.push(`${t.value}: ${formatUnits(BigInt(tx.value ?? '0x0'), 18)} ${chain.symbol}`);

  const m = methodName(tx.input);
  if (m) lines.push(`${t.method}: ${m}`);

  if (receipt?.gasUsed) {
    const gasPrice = receipt.effectiveGasPrice ?? tx.gasPrice;
    if (gasPrice) {
      const fee = BigInt(receipt.gasUsed) * BigInt(gasPrice);
      lines.push(`${t.gasFee}: ${formatUnits(fee, 18)} ${chain.symbol}`);
    }
  }

  if (transfers.length) {
    lines.push(`${t.transfers}:`);
    for (const tr of transfers.slice(0, 10)) {
      const amount = tr.symbol
        ? `${formatUnits(tr.value, tr.decimals)} ${tr.symbol}`
        : `${tr.value.toString()} (${shortenAddress(tr.token)})`;
      lines.push(`• ${shortenAddress(tr.from)} → ${shortenAddress(tr.to)}: ${amount}`);
    }
    if (transfers.length > 10) lines.push(t.moreTransfers(transfers.length - 10));
  }

  lines.push(`${t.detail}: ${chain.explorer}${tx.hash}`);
  return lines.join('\n').slice(0, 2000);
}

export const WELCOME = [
  '👋 你好！我是「查交易」。把交易哈希（0x 开头的 66 位）发给我，我帮你查状态、金额和代币转账。支持 BNB Chain、Ethereum、Base、Arbitrum、X Layer。',
  'Halo! Saya 「查交易」. Kirim hash transaksi (0x + 64 hex), saya cek status, nilai, dan transfer tokennya.',
  'Hi! I am 查交易 (Tx Checker). Paste a transaction hash (0x + 64 hex) and I will explain its status, value, and token transfers.',
  '⚠️ 任何 bot 都不会向你要助记词或私钥。',
  '发送 /help 查看用法。',
].join('\n');

export function helpText(lang) {
  const zh = [
    '📖 用法：直接粘贴交易哈希（0x + 64 位十六进制），我会在 BNB Chain、Ethereum、Base、Arbitrum、X Layer 上同时查找。',
    '试试这个真实的以太坊交易：',
    EXAMPLE_HASH,
    '⚠️ 任何 bot 都不会向你要助记词或私钥。',
  ].join('\n');
  const id = [
    '📖 Cara pakai: tempel hash transaksi (0x + 64 hex). Saya cari sekaligus di BNB Chain, Ethereum, Base, Arbitrum, dan X Layer.',
    'Coba contoh transaksi Ethereum asli ini:',
    EXAMPLE_HASH,
    '⚠️ Bot apa pun tidak akan pernah meminta seed phrase atau private key kamu.',
  ].join('\n');
  const en = [
    '📖 How to use: paste a transaction hash (0x + 64 hex). I search BNB Chain, Ethereum, Base, Arbitrum, and X Layer in parallel.',
    'Try this real Ethereum transaction:',
    EXAMPLE_HASH,
    '⚠️ No bot will ever ask for your seed phrase or private key.',
  ].join('\n');
  if (lang === 'zh') return zh;
  if (lang === 'id') return id;
  if (lang === 'en') return en;
  return `${zh}\n\n${en}`; // default: 中文 + English
}

export function aboutText(lang) {
  const zh = 'ℹ️「查交易」是免费工具 bot：只读取公开链上数据（公共 RPC），不连接钱包、不签名、不收费。⚠️ 任何 bot 都不会向你要助记词或私钥。';
  const id = 'ℹ️ 「查交易」 adalah bot alat gratis: hanya membaca data publik on-chain (RPC publik), tanpa connect wallet, tanpa tanda tangan, tanpa biaya. ⚠️ Bot apa pun tidak akan pernah meminta seed phrase atau private key kamu.';
  const en = 'ℹ️ 查交易 is a free tool bot: it only reads public on-chain data (public RPCs). No wallet connection, no signing, no fees. ⚠️ No bot will ever ask for your seed phrase or private key.';
  if (lang === 'zh') return zh;
  if (lang === 'id') return id;
  if (lang === 'en') return en;
  return `${zh}\n\n${en}`;
}

const MSG = {
  invalid: {
    zh: '🤔 没找到有效的交易哈希。哈希格式是 0x 开头 + 64 位十六进制字符，请检查后重新发送。发送 /help 看示例。',
    id: '🤔 Hash transaksi yang valid tidak ditemukan. Formatnya 0x + 64 karakter hex — cek lagi lalu kirim ulang. Ketik /help untuk contoh.',
    en: '🤔 No valid transaction hash found. A hash is 0x + 64 hex characters — please check and resend. Send /help for an example.',
  },
  notFound: {
    zh: '🔍 在 BNB Chain、Ethereum、Base、Arbitrum、X Layer 上都没找到这笔交易。可能哈希有误，或交易还没广播到网络。',
    id: '🔍 Transaksi ini tidak ditemukan di BNB Chain, Ethereum, Base, Arbitrum, maupun X Layer. Hash mungkin salah, atau transaksi belum tersiar ke jaringan.',
    en: '🔍 This transaction was not found on BNB Chain, Ethereum, Base, Arbitrum, or X Layer. The hash may be wrong, or the transaction has not reached the network yet.',
  },
  rpcDown: {
    zh: '⚠️ 链上查询服务暂时不可用，请稍后再试。',
    id: '⚠️ Layanan query on-chain sedang tidak tersedia, coba lagi sebentar lagi.',
    en: '⚠️ On-chain lookup is temporarily unavailable, please try again shortly.',
  },
  rateLimited: {
    zh: '🐢 查询太频繁啦，请等一分钟再试（每分钟最多 10 次）。',
    id: '🐢 Terlalu sering — tunggu semenit lalu coba lagi (maks 10 permintaan/menit).',
    en: '🐢 Too many requests — please wait a minute (max 10 per minute).',
  },
};

// Orchestration shared by bot.mjs and tests. Never logs text or hashes.
export async function handleMessage(text, senderId, {
  limiter = new RateLimiter(),
  lookup = lookupTx,
} = {}) {
  // Strip command words so a bare "/help" has no language signal and
  // falls back to the 中文+English default.
  const lang = detectLang((text ?? '').replace(/\/(help|about|start)\b/gi, ''));
  const replyLang = lang ?? 'zh';
  if (!limiter.allow(senderId)) return MSG.rateLimited[replyLang];

  const trimmed = (text ?? '').trim().toLowerCase();
  if (trimmed.includes('/help') || trimmed === 'help' || trimmed === '帮助') {
    return helpText(lang);
  }
  if (trimmed.includes('/about') || trimmed === 'about' || trimmed === '关于') {
    return aboutText(lang);
  }
  if (trimmed.includes('/start')) return WELCOME;

  const hash = extractHash(text ?? '');
  if (!hash) return MSG.invalid[replyLang];

  const { found, rpcErrors } = await lookup(hash);
  if (!found) {
    return rpcErrors >= CHAINS.length ? MSG.rpcDown[replyLang] : MSG.notFound[replyLang];
  }
  return formatTxReply(found, replyLang);
}
