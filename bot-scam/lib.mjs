// 防骗眼 (Scam Eye) — pure logic, no external dependencies.
// Heuristic checker for suspicious links / messages / addresses / calldata.
// It NEVER declares anything "definitely safe": absence of findings only
// means no known red flag was matched.

export const OFFICIAL_DOMAINS = ['tapeai.net', 'tapeai.store', 'tapetape.org', 'taperelay.com'];
const BRAND_WORDS = ['tapeai', 'tapetape', 'taperelay', 'tapeout'];
const SHORTENERS = new Set([
  'bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 's.id', 'tiny.cc',
]);
const SUSPICIOUS_TLDS = new Set(['xyz', 'top', 'click', 'site', 'online', 'vip', 'cc', 'buzz', 'fun', 'live', 'icu', 'sbs', 'cfd']);
export const BSC_RPC = 'https://bsc-dataseed.binance.org';

// Scoring thresholds (sum of finding weights):
//   0–14 low （低）, 15–39 medium （中）, >=40 high （高）.
export const THRESHOLDS = { medium: 15, high: 40 };
export function levelForScore(score) {
  if (score >= THRESHOLDS.high) return 'high';
  if (score >= THRESHOLDS.medium) return 'medium';
  return 'low';
}

// ---------- language detection ----------
const ID_WORDS = new Set(('saya aku kamu anda yang dan atau untuk dengan dari ini itu tidak akan bisa mau ' +
  'tolong apakah bagaimana kenapa kapan dimana kirim masukkan verifikasi kata sandi kunci pribadi frasa ' +
  'klaim sekarang terbatas gratis dompet transfer uang hadiah pemenang segera jangan aman penipuan tautan').split(' '));

export function detectLang(text) {
  const s = String(text ?? '');
  if (/[\u3400-\u9fff]/.test(s)) return 'zh';
  const words = s.toLowerCase().match(/[a-z]+/g) || [];
  let hits = 0;
  for (const w of words) if (ID_WORDS.has(w)) hits++;
  if (hits >= 2 || (hits >= 1 && words.length <= 6)) return 'id';
  return 'en';
}

// ---------- Keccak-256 (pure JS, BigInt lanes) ----------
const MASK64 = (1n << 64n) - 1n;
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
// rotation offsets, index = x + 5*y
const RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const rotl = (v, n) => (n === 0 ? v : ((v << BigInt(n)) | (v >> BigInt(64 - n))) & MASK64);

function keccakF(state) {
  for (let round = 0; round < 24; round++) {
    const c = [], d = [];
    for (let x = 0; x < 5; x++) c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    for (let x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) state[x + 5 * y] ^= d[x];
    const b = new Array(25);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {
      b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(state[x + 5 * y], RHO[x + 5 * y]);
    }
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {
      state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & MASK64) & b[((x + 2) % 5) + 5 * y]);
    }
    state[0] ^= RC[round];
  }
}

export function keccak256Hex(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const rate = 136; // 1088-bit rate for Keccak-256
  const state = new Array(25).fill(0n);
  const padded = new Uint8Array(Math.ceil((bytes.length + 1) / rate) * rate);
  padded.set(bytes);
  padded[bytes.length] |= 0x01; // Keccak pad10*1 domain bit (not SHA3's 0x06)
  padded[padded.length - 1] |= 0x80;
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate; i++) {
      const lane = Math.floor(i / 8);
      state[lane] ^= BigInt(padded[off + i]) << BigInt(8 * (i % 8));
    }
    keccakF(state);
  }
  let hex = '';
  for (let i = 0; i < 32; i++) {
    const byte = Number((state[Math.floor(i / 8)] >> BigInt(8 * (i % 8))) & 0xffn);
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}

// EIP-55 checksum. Returns 'valid' | 'invalid' | 'none' (all lower/upper case).
export function checksumStatus(address) {
  const hex = address.slice(2);
  const lower = hex.toLowerCase();
  const hash = keccak256Hex(lower);
  let expected = '0x';
  for (let i = 0; i < 40; i++) {
    expected += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  if (expected === address) return 'valid';
  // All-lower/all-upper that is not the checksummed form carries no checksum.
  if (hex === lower || hex === hex.toUpperCase()) return 'none';
  return 'invalid';
}
export const isValidChecksum = (a) => checksumStatus(a) === 'valid';
export const shortAddr = (a) => `${a.slice(0, 6)}…${a.slice(-4)}`;

// ---------- seed-phrase detection (never echoes the words) ----------
// Common sentence words that are NOT BIP39 words; >=2 of them => ordinary sentence.
const SENTENCE_WORDS = new Set(('the and for with this that from your are was were have has would could ' +
  'saya yang untuk dengan adalah ini itu dari pada tidak akan bisa mau pergi pasar besok bersama teman membeli ' +
  'tolong jelaskan bagaimana cara menggunakan aplikasi aman pemula').split(' '));

export function looksLikeSeedPhrase(text) {
  const tokens = String(text ?? '').trim().split(/\s+/).filter(Boolean);
  let run = [];
  const checkRun = (r) => {
    if (r.length < 12) return false;
    // Exact mnemonic lengths, or a longer run that contains one.
    const sentenceHits = r.filter((w) => SENTENCE_WORDS.has(w)).length;
    return sentenceHits < 2;
  };
  for (const tok of tokens) {
    if (/^[a-z]{3,8}$/.test(tok)) {
      run.push(tok);
      if ([12, 15, 18, 21, 24].includes(run.length) && checkRun(run)) return true;
    } else {
      if (checkRun(run)) return true;
      run = [];
    }
  }
  return checkRun(run);
}

// ---------- localized strings ----------
const L = {
  level: { low: { zh: '低', en: 'low', id: 'rendah' }, medium: { zh: '中', en: 'medium', id: 'sedang' }, high: { zh: '高', en: 'high', id: 'tinggi' } },
  header: {
    zh: (s, lv) => `👁 防骗眼检查结果：风险 ${lv}（分数 ${s}）`,
    en: (s, lv) => `👁 Scam Eye result: ${lv} risk (score ${s})`,
    id: (s, lv) => `👁 Hasil 防骗眼: risiko ${lv} (skor ${s})`,
  },
  noFindings: {
    zh: '没有匹配到已知危险信号——但这不等于安全，新骗局每天都在出现。',
    en: 'No known red flag matched — that does NOT mean it is safe; new scams appear daily.',
    id: 'Tidak ada sinyal bahaya yang dikenal terdeteksi — itu BUKAN berarti aman; penipuan baru muncul tiap hari.',
  },
  stepsTitle: { zh: '安全下一步：', en: 'Safer next steps:', id: 'Langkah aman berikutnya:' },
  disclaimer: {
    zh: '⚠️ 这只是启发式检查，不是保证。拿不准就不要点、不要签、不要转。',
    en: '⚠️ Heuristic check only, not a guarantee. If unsure: do not click, do not sign, do not send.',
    id: '⚠️ Ini hanya cek heuristik, bukan jaminan. Kalau ragu: jangan klik, jangan tanda tangan, jangan kirim.',
  },
};
const R = (zh, en, id) => ({ zh, en, id });

// ---------- individual checks (each pushes {code, weight, reason}) ----------
function extractHosts(text) {
  const hosts = [];
  const urlRe = /(?:https?:\/\/)?(?:www\.)?([a-z0-9\u0080-\uffff](?:[a-z0-9\u0080-\uffff-]*[a-z0-9\u0080-\uffff])?(?:\.[a-z0-9\u0080-\uffff](?:[a-z0-9\u0080-\uffff-]*[a-z0-9\u0080-\uffff])?)+)(?::\d+)?(?:\/[^\s]*)?/gi;
  for (const m of text.matchAll(urlRe)) {
    const host = m[1].toLowerCase();
    // Require a plausible TLD or an explicit scheme/www, to avoid matching prose like "e.g. this".
    const tld = host.split('.').pop();
    if (/^https?:\/\//i.test(m[0]) || /^www\./i.test(m[0]) || /^[a-z]{2,24}$/.test(tld) || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) hosts.push(host);
  }
  return [...new Set(hosts)];
}
export const isOfficialHost = (host) => OFFICIAL_DOMAINS.some((d) => host === d || host.endsWith('.' + d));

function checkDomains(text, findings) {
  const hosts = extractHosts(text);
  for (const host of hosts) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      findings.push({ code: 'ip-host', weight: 25, reason: R(
        `链接用 IP 地址作主机（${host}），正规服务几乎不会这样。`,
        `Link uses a raw IP address as host (${host}); legitimate services almost never do.`,
        `Link memakai alamat IP sebagai host (${host}); layanan resmi hampir tidak pernah begitu.`) });
      continue;
    }
    if (isOfficialHost(host)) {
      findings.push({ code: 'official-domain', weight: 0, reason: R(
        `${host} 是官方域名（仍要确认页面内容本身）。`,
        `${host} is an official domain (still verify the page content itself).`,
        `${host} adalah domain resmi (tetap periksa isi halamannya).`) });
      continue;
    }
    const squashed = host.replace(/[-.]/g, '');
    const brand = BRAND_WORDS.find((b) => squashed.includes(b));
    const tld = host.split('.').pop();
    if (brand) {
      findings.push({ code: 'lookalike-domain', weight: 45, reason: R(
        `${host} 含有「${brand}」但不是官方域名（官方只有 ${OFFICIAL_DOMAINS.join('、')}），很像仿冒站。`,
        `${host} contains "${brand}" but is not an official domain (official: ${OFFICIAL_DOMAINS.join(', ')}) — looks like an impersonation site.`,
        `${host} mengandung "${brand}" tapi bukan domain resmi (resmi: ${OFFICIAL_DOMAINS.join(', ')}) — mirip situs peniru.`) });
      if (SUSPICIOUS_TLDS.has(tld)) {
        findings.push({ code: 'suspicious-tld', weight: 10, reason: R(
          `该仿冒域名还用了 .${tld} 这种常被滥用的后缀。`,
          `That lookalike also uses a commonly abused .${tld} suffix.`,
          `Domain peniru itu juga memakai akhiran .${tld} yang sering disalahgunakan.`) });
      }
    }
    if (host.includes('xn--')) {
      findings.push({ code: 'punycode', weight: 30, reason: R(
        `${host} 是 punycode（xn--）域名，可能用形近字冒充正规域名。`,
        `${host} is a punycode (xn--) domain, which can mimic a real domain with lookalike characters.`,
        `${host} adalah domain punycode (xn--), bisa meniru domain asli dengan huruf mirip.`) });
    }
    if (SHORTENERS.has(host)) {
      findings.push({ code: 'shortener', weight: 25, reason: R(
        `${host} 是短链接，真实目的地被隐藏，点开前无法确认去向。`,
        `${host} is a URL shortener — the real destination is hidden until you click.`,
        `${host} adalah pemendek link — tujuan aslinya tersembunyi sebelum diklik.`) });
    }
  }
  return hosts;
}

const near = (a, b) => new RegExp(`(?:${a})[^\\n]{0,24}(?:${b})|(?:${b})[^\\n]{0,24}(?:${a})`, 'i');
function checkSecretRequests(text, findings) {
  const secretAsk = [
    near('助记词|私钥|密码', '发送|输入|验证|告诉|提供|发给我|填入'),
    near('seed phrase|mnemonic|private key|password', 'send|enter|verify|share|provide|input|give'),
    near('frasa seed|seed phrase|kata sandi|kunci pribadi|password', 'kirim|masukkan|verifikasi|berikan|input|isi'),
  ];
  if (secretAsk.some((re) => re.test(text))) {
    findings.push({ code: 'secret-request', weight: 55, reason: R(
      '对方在索要助记词/私钥/密码。任何正规客服或 bot 都不会向你要这些，给了钱包就归别人了。',
      'This asks for a seed phrase / private key / password. No legitimate support or bot ever asks for those — whoever has them owns the wallet.',
      'Ini meminta frasa seed / kunci pribadi / kata sandi. Support atau bot resmi tidak pernah memintanya — siapa yang pegang, dia pemilik dompetnya.') });
  }
  const supportAsk = [
    near('客服|官方客服', '转账|验证钱包|转移|汇款|充值'),
    near('support team|customer support|official support', 'transfer|verify (?:your )?wallet|send funds|deposit'),
    near('tim support|layanan pelanggan|admin resmi', 'transfer|verifikasi dompet|kirim dana|deposit'),
  ];
  if (supportAsk.some((re) => re.test(text))) {
    findings.push({ code: 'fake-support', weight: 40, reason: R(
      '自称客服却要求转账/验证钱包，是经典冒充客服骗局。',
      'Claims to be support yet asks for a transfer / wallet verification — classic fake-support scam.',
      'Mengaku tim support tapi minta transfer/verifikasi dompet — penipuan support palsu klasik.') });
  }
}

function checkUrgency(text, hasLink, findings) {
  const bait = /限时|最后机会|立即领取|空投领取|免费领取|马上过期|claim now|limited time|free mint|airdrop claim|act fast|last chance|klaim sekarang|terbatas|airdrop gratis|segera klaim|kesempatan terakhir/i;
  if (bait.test(text)) {
    findings.push({ code: 'urgency-bait', weight: hasLink ? 35 : 18, reason: R(
      hasLink ? '「限时/立即领取/空投」式催促 + 链接，是钓鱼页的典型组合。' : '有「限时/立即领取/空投」式催促话术，骗子常用紧迫感让你来不及核实。',
      hasLink ? 'Urgency/airdrop bait combined with a link is a classic phishing-page pattern.' : 'Urgency/airdrop bait wording — scammers use time pressure so you cannot verify.',
      hasLink ? 'Umpan urgensi/airdrop digabung link adalah pola halaman phishing klasik.' : 'Ada umpan urgensi/airdrop — penipu memakai tekanan waktu agar kamu tidak sempat memeriksa.') });
  }
}

// ---------- calldata ----------
const wordAt = (hex, i) => hex.slice(10 + i * 64, 10 + (i + 1) * 64); // hex includes 0x + 4-byte selector
const addrFromWord = (w) => '0x' + w.slice(-40);

function checkCalldata(text, findings) {
  for (const m of text.matchAll(/0x[0-9a-fA-F]{8,}/g)) {
    const hex = m[0].toLowerCase();
    if (hex.length === 42) continue; // plain address, handled elsewhere
    const selector = hex.slice(0, 10);
    const hasWords = (n) => hex.length >= 10 + n * 64;
    if (selector === '0x095ea7b3' && hasWords(2)) { // approve(spender, amount)
      const spender = addrFromWord(wordAt(hex, 0));
      const amount = BigInt('0x' + wordAt(hex, 1));
      if (amount >= 2n ** 200n) {
        findings.push({ code: 'approve-unlimited', weight: 55, reason: R(
          `这是 approve 无限授权：允许 ${shortAddr(spender)} 任意转走该代币（额度近乎无限）。签了对方可随时掏空。`,
          `This is an UNLIMITED approve: ${shortAddr(spender)} could move any amount of that token, any time. Signing can drain the wallet.`,
          `Ini approve TANPA BATAS: ${shortAddr(spender)} bisa memindahkan token itu berapa pun, kapan pun. Menandatangani bisa menguras dompet.`) });
      } else if (amount === 0n) {
        findings.push({ code: 'approve-zero', weight: 0, reason: R(
          `这是 approve 额度为 0（撤销对 ${shortAddr(spender)} 的授权），通常是安全操作。`,
          `This approve sets allowance to 0 (revoking ${shortAddr(spender)}), usually a safety action.`,
          `Approve ini mengatur jatah ke 0 (mencabut izin ${shortAddr(spender)}), biasanya tindakan aman.`) });
      } else {
        findings.push({ code: 'approve-limited', weight: 12, reason: R(
          `这是 approve 有限授权：允许 ${shortAddr(spender)} 转走最多 ${amount.toString()}（最小单位）。确认 spender 是你信任的合约再签。`,
          `This is a limited approve: ${shortAddr(spender)} may move up to ${amount.toString()} (smallest unit). Only sign if that spender is a contract you trust.`,
          `Ini approve terbatas: ${shortAddr(spender)} boleh memindahkan maks ${amount.toString()} (satuan terkecil). Tandatangani hanya jika spender itu kontrak yang kamu percaya.`) });
      }
    } else if (selector === '0xa22cb465' && hasWords(2)) { // setApprovalForAll(operator, bool)
      const operator = addrFromWord(wordAt(hex, 0));
      const approved = BigInt('0x' + wordAt(hex, 1)) !== 0n;
      if (approved) {
        findings.push({ code: 'approval-for-all', weight: 55, reason: R(
          `这是 setApprovalForAll(true)：把整个 NFT/代币集合的处置权交给 ${shortAddr(operator)}，对方可全部转走。`,
          `This is setApprovalForAll(true): full control of the whole NFT/token collection goes to ${shortAddr(operator)}, which could take everything.`,
          `Ini setApprovalForAll(true): kendali penuh atas seluruh koleksi NFT/token diberikan ke ${shortAddr(operator)}, yang bisa mengambil semuanya.`) });
      } else {
        findings.push({ code: 'approval-for-all-off', weight: 0, reason: R(
          `这是 setApprovalForAll(false)，撤销对 ${shortAddr(operator)} 的全权授权，通常是安全操作。`,
          `This is setApprovalForAll(false), revoking full approval for ${shortAddr(operator)} — usually a safety action.`,
          `Ini setApprovalForAll(false), mencabut izin penuh ${shortAddr(operator)} — biasanya tindakan aman.`) });
      }
    } else if ((selector === '0xa9059cbb' && hasWords(2)) || (selector === '0x23b872dd' && hasWords(3))) {
      const isFrom = selector === '0x23b872dd';
      const to = addrFromWord(wordAt(hex, isFrom ? 1 : 0));
      const amount = BigInt('0x' + wordAt(hex, isFrom ? 2 : 1));
      findings.push({ code: 'token-transfer', weight: 8, reason: R(
        `这是代币 ${isFrom ? 'transferFrom' : 'transfer'}：转 ${amount.toString()}（最小单位）给 ${shortAddr(to)}。确认收款方无误再签。`,
        `This is a token ${isFrom ? 'transferFrom' : 'transfer'} of ${amount.toString()} (smallest unit) to ${shortAddr(to)}. Confirm the recipient before signing.`,
        `Ini ${isFrom ? 'transferFrom' : 'transfer'} token sebesar ${amount.toString()} (satuan terkecil) ke ${shortAddr(to)}. Pastikan penerimanya benar sebelum tanda tangan.`) });
    } else if (hex.length >= 74) {
      findings.push({ code: 'unknown-calldata', weight: 10, reason: R(
        `这段 calldata 的函数选择器 ${selector} 不在我认识的清单里。不要盲签看不懂的交易。`,
        `This calldata selector ${selector} is not one I recognize. Never blind-sign a transaction you cannot read.`,
        `Selector calldata ${selector} tidak saya kenali. Jangan pernah tanda tangan buta transaksi yang tidak bisa kamu baca.`) });
    }
  }
}

// ---------- address + optional on-chain code check ----------
export async function checkAddressCode(address, fetchFn = fetch) {
  const res = await fetchFn(BSC_RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getCode', params: [address, 'latest'] }),
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(data.error.message || 'RPC error');
  const code = data.result;
  return { isContract: typeof code === 'string' && code !== '0x' && code !== '0x0', codeBytes: typeof code === 'string' ? (code.length - 2) / 2 : 0 };
}

async function checkAddresses(text, findings, fetchFn) {
  const addrs = [...new Set([...text.matchAll(/(?<![0-9a-fA-Fx])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g)].map((m) => m[0]))];
  for (const addr of addrs.slice(0, 3)) {
    const cs = checksumStatus(addr);
    if (cs === 'invalid') {
      findings.push({ code: 'bad-checksum', weight: 30, reason: R(
        `地址 ${shortAddr(addr)} 的 EIP-55 校验和不对——可能抄错了字符，或被人动过手脚。不要往这个地址转钱。`,
        `Address ${shortAddr(addr)} has an invalid EIP-55 checksum — a character may be mistyped or tampered with. Do not send funds to it.`,
        `Alamat ${shortAddr(addr)} checksum EIP-55-nya salah — mungkin salah salin atau diubah orang. Jangan kirim dana ke alamat ini.`) });
    } else if (cs === 'valid') {
      findings.push({ code: 'good-checksum', weight: 0, reason: R(
        `地址 ${shortAddr(addr)} 格式与 EIP-55 校验和正确（只证明没抄错，不证明对方可信）。`,
        `Address ${shortAddr(addr)} is well-formed with a valid EIP-55 checksum (proves no typo, not that the owner is trustworthy).`,
        `Alamat ${shortAddr(addr)} format dan checksum EIP-55-nya benar (membuktikan tidak salah salin, bukan pemiliknya terpercaya).`) });
    } else {
      findings.push({ code: 'no-checksum', weight: 5, reason: R(
        `地址 ${shortAddr(addr)} 全小写/全大写，没有校验和可验，抄错也看不出来。逐字核对首尾。`,
        `Address ${shortAddr(addr)} is all lower/upper case with no checksum to verify; a typo would be invisible. Compare start and end carefully.`,
        `Alamat ${shortAddr(addr)} semua huruf kecil/besar tanpa checksum; salah salin tidak akan ketahuan. Bandingkan awal dan akhirnya teliti.`) });
    }
  }
  if (addrs.length && fetchFn) {
    const addr = addrs[0];
    try {
      const { isContract } = await checkAddressCode(addr, fetchFn);
      findings.push(isContract
        ? { code: 'is-contract', weight: 8, reason: R(
            `${shortAddr(addr)} 在 BNB Chain 上是合约地址（有代码）。合约≠可信，签名前核实它到底是谁的合约。`,
            `${shortAddr(addr)} is a contract on BNB Chain (has code). Contract ≠ trustworthy; verify whose contract it is before signing.`,
            `${shortAddr(addr)} adalah kontrak di BNB Chain (ada kodenya). Kontrak ≠ terpercaya; pastikan kontrak siapa ini sebelum tanda tangan.`) }
        : { code: 'is-eoa', weight: 0, reason: R(
            `${shortAddr(addr)} 在 BNB Chain 上是普通钱包地址（EOA，无合约代码）。`,
            `${shortAddr(addr)} is a plain wallet (EOA, no contract code) on BNB Chain.`,
            `${shortAddr(addr)} adalah dompet biasa (EOA, tanpa kode kontrak) di BNB Chain.`) });
    } catch {
      findings.push({ code: 'rpc-unavailable', weight: 0, reason: R(
          '现在连不上 BNB Chain RPC，没法确认这是合约还是普通钱包，稍后再试。',
          'Cannot reach the BNB Chain RPC right now, so contract-vs-wallet could not be checked. Try again later.',
          'RPC BNB Chain tidak bisa dihubungi sekarang, jadi kontrak-atau-dompet tidak bisa dicek. Coba lagi nanti.') });
    }
  }
  return addrs;
}

// ---------- safer-next-step suggestions, keyed by finding code ----------
const STEPS = {
  'lookalike-domain': R('不要在这个站连接钱包；手动输入官方域名 tapeai.net 再进入。',
    'Do not connect a wallet on that site; type the official domain tapeai.net yourself.',
    'Jangan hubungkan dompet di situs itu; ketik sendiri domain resmi tapeai.net.'),
  'shortener': R('先用链接展开工具看清真实目的地，或直接去官方渠道找入口。',
    'Expand the short link to see the real destination first, or use the official entry point.',
    'Buka dulu tujuan asli link pendek itu, atau pakai pintu masuk resmi.'),
  'ip-host': R('不要打开 IP 主机的链接，去官方域名手动进入。',
    'Do not open the IP-host link; go to the official domain manually.',
    'Jangan buka link berhost IP; masuk manual lewat domain resmi.'),
  'punycode': R('逐字核对域名拼写，形近字仿冒最常见。',
    'Compare the domain spelling character by character; lookalike letters are the usual trick.',
    'Bandingkan ejaan domain huruf demi huruf; huruf mirip adalah trik yang biasa.'),
  'secret-request': R('立刻停止对话并拉黑。任何 bot 都不会向你要助记词或私钥。',
    'Stop the conversation and block them. No bot will ever ask for your seed phrase or private key.',
    'Hentikan percakapan dan blokir. Bot mana pun tidak akan meminta frasa seed atau kunci pribadimu.'),
  'fake-support': R('只通过官方域名/官方公告里的渠道联系客服，不要回私信里的「客服」。',
    'Contact support only via channels listed on the official domain/announcements, never a DM "support".',
    'Hubungi support hanya lewat kanal di domain/pengumuman resmi, jangan lewat "support" di DM.'),
  'urgency-bait': R('先停 10 分钟，去官方公告核实活动是否真实存在。',
    'Pause 10 minutes and verify the campaign exists in official announcements.',
    'Berhenti 10 menit, verifikasi kampanyenya benar ada di pengumuman resmi.'),
  'approve-unlimited': R('不要签无限授权；改成只授权实际需要的额度，签完后定期撤销授权。',
    'Do not sign unlimited approvals; approve only the exact amount needed, and revoke allowances regularly.',
    'Jangan tanda tangan approve tanpa batas; setujui hanya jumlah yang dibutuhkan, dan cabut izin secara berkala.'),
  'approval-for-all': R('不要签 setApprovalForAll，除非你完全确认对方合约且正在用正规市场。',
    'Do not sign setApprovalForAll unless you fully verified the contract on a legitimate marketplace.',
    'Jangan tanda tangan setApprovalForAll kecuali kontraknya sudah terverifikasi penuh di marketplace resmi.'),
  'bad-checksum': R('从原始来源重新复制地址，不要手打、不要用这个版本转账。',
    'Re-copy the address from the original source; do not type it by hand or send to this version.',
    'Salin ulang alamat dari sumber aslinya; jangan ketik manual atau kirim ke versi ini.'),
  'unknown-calldata': R('用钱包的模拟/预览功能看清这笔交易到底做什么，看不懂就不签。',
    'Use your wallet simulation/preview to see what the transaction does; if you cannot read it, do not sign.',
    'Pakai simulasi/pratinjau dompet untuk melihat isi transaksi; kalau tidak paham, jangan tanda tangan.'),
  'is-contract': R('在区块浏览器核实合约的创建者与源码验证状态。',
    'Check the contract creator and source-verification status on a block explorer.',
    'Periksa pembuat kontrak dan status verifikasi source code di block explorer.'),
};
const GENERIC_STEP = R('拿不准时先不点、不签、不转，去官方渠道核实。',
  'When unsure: do not click, sign, or send — verify via official channels first.',
  'Kalau ragu: jangan klik, tanda tangan, atau kirim — verifikasi dulu lewat kanal resmi.');

// ---------- main analysis ----------
export async function analyze(text, { fetchFn = fetch } = {}) {
  const input = String(text ?? '').slice(0, 4000);
  const lang = detectLang(input);
  const findings = [];
  const hosts = checkDomains(input, findings);
  checkSecretRequests(input, findings);
  checkUrgency(input, hosts.length > 0, findings);
  checkCalldata(input, findings);
  await checkAddresses(input, findings, fetchFn);
  if (!findings.length) {
    findings.push({ code: 'nothing-matched', weight: 0, reason: R(L.noFindings.zh, L.noFindings.en, L.noFindings.id) });
  }
  const score = findings.reduce((a, f) => a + f.weight, 0);
  const level = levelForScore(score);
  const steps = [];
  for (const f of findings) {
    const s = STEPS[f.code];
    if (s && !steps.includes(s)) steps.push(s);
  }
  if (!steps.length) steps.push(GENERIC_STEP);
  return { lang, score, level, findings, steps: steps.slice(0, 5) };
}

export function formatResult(result, lang = result.lang) {
  const lines = [L.header[lang](result.score, L.level[result.level][lang]), ''];
  for (const f of result.findings.slice(0, 8)) lines.push(`• ${f.reason[lang]}`);
  lines.push('', L.stepsTitle[lang]);
  for (const s of result.steps) lines.push(`• ${s[lang]}`);
  lines.push('', L.disclaimer[lang]);
  let out = lines.join('\n');
  if (out.length > 1900) out = out.slice(0, 1897) + '…';
  return out;
}

// ---------- seed-phrase emergency reply (words are NEVER repeated) ----------
export const SEED_WARNING = [
  '🚨 警告：你刚才发的内容很像助记词！不要再发给任何人。任何 bot 都不会向你要助记词或私钥。如果这是真的助记词，请当作已经泄露：立刻把资产转到一个全新钱包，旧钱包不要再用。',
  '🚨 WARNING: what you just sent looks like a seed phrase! Never send it to anyone. No bot will ever ask for your seed phrase or private key. If it is real, treat it as leaked: move funds to a brand-new wallet now and abandon the old one.',
  '🚨 PERINGATAN: yang baru kamu kirim mirip frasa seed! Jangan kirim ke siapa pun. Bot mana pun tidak akan meminta frasa seed atau kunci pribadimu. Kalau itu asli, anggap sudah bocor: pindahkan dana ke dompet baru sekarang dan tinggalkan dompet lama.',
].join('\n\n');

// ---------- canned texts ----------
export const WELCOME = [
  '👁 我是防骗眼。把可疑的链接、消息、0x 地址或交易数据（calldata）发给我，我会给出风险等级和原因。记住：任何 bot 都不会向你要助记词或私钥。发送 /help 看用法。',
  '👁 I am Scam Eye （防骗眼）. Send me a suspicious link, message, 0x address, or transaction calldata and I will rate the risk with reasons. Remember: no bot will ever ask for your seed phrase or private key. Send /help for usage.',
  '👁 Saya 防骗眼 (Scam Eye). Kirim link, pesan, alamat 0x, atau calldata transaksi yang mencurigakan, saya beri tingkat risiko beserta alasannya. Ingat: bot mana pun tidak akan meminta frasa seed atau kunci pribadimu. Kirim /help untuk cara pakai.',
].join('\n\n');

export const HELP = [
  '用法：直接粘贴要检查的内容即可，例如：',
  '• https://tapeai.net （官方域名示例）',
  '• claim now, free airdrop: https://bit.ly/xxxx （可疑示例）',
  '• 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe （地址示例）',
  '• 以 0x095ea7b3 开头的 approve 交易数据',
  '命令：/help 用法，/about 关于。⚠️ 千万不要把真的助记词发给我或任何人。',
  '',
  'Usage: just paste what you want checked, e.g. a link, a suspicious message, a 0x address, or approve calldata starting with 0x095ea7b3. Commands: /help, /about. ⚠️ Never send a real seed phrase to me or anyone.',
  '',
  'Cara pakai: tempel saja yang mau dicek — link, pesan mencurigakan, alamat 0x, atau calldata approve yang diawali 0x095ea7b3. Perintah: /help, /about. ⚠️ Jangan pernah kirim frasa seed asli ke saya atau siapa pun.',
].join('\n');

export const ABOUT = [
  '👁 防骗眼：启发式防骗检查工具。检查仿冒域名、短链接、索要助记词、催促话术、无限授权（approve / setApprovalForAll）、地址校验和与合约识别（BNB Chain RPC）。',
  '它不能保证任何东西安全——没查出问题不等于没问题。',
  '',
  '👁 Scam Eye: a heuristic anti-scam checker for lookalike domains, short links, seed-phrase requests, urgency bait, unlimited approvals, address checksums, and contract detection (BNB Chain RPC). It cannot guarantee anything is safe — no finding does not mean no risk.',
  '',
  '👁 防骗眼 (Scam Eye): pemeriksa anti-penipuan heuristik — domain peniru, link pendek, permintaan frasa seed, umpan urgensi, approve tanpa batas, checksum alamat, dan deteksi kontrak (RPC BNB Chain). Tidak bisa menjamin apa pun aman — tidak ada temuan bukan berarti tidak ada risiko.',
].join('\n');

// ---------- rate limiting ----------
export function createRateLimiter({ limit = 10, windowMs = 60000, now = Date.now } = {}) {
  const hits = new Map();
  return {
    allow(id) {
      const t = now();
      const arr = (hits.get(id) || []).filter((x) => t - x < windowMs);
      if (arr.length >= limit) { hits.set(id, arr); return false; }
      arr.push(t);
      hits.set(id, arr);
      return true;
    },
  };
}
export const RATE_LIMIT_MSG = '⏳ 太快了，请稍等一分钟再发。/ Too fast — please wait a minute. / Terlalu cepat — tunggu semenit ya.';

// ---------- top-level message handler (used by bot.mjs and tests) ----------
export async function handleMessage(text, opts = {}) {
  const input = String(text ?? '').trim();
  if (!input) return HELP;
  const cmd = input.toLowerCase();
  if (cmd === '/help' || cmd === 'help' || cmd === '帮助') return HELP;
  if (cmd === '/about' || cmd === 'about' || cmd === '关于') return ABOUT;
  if (looksLikeSeedPhrase(input)) return SEED_WARNING;
  const result = await analyze(input, opts);
  return formatResult(result);
}
