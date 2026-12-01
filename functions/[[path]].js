// ==================== CONFIG ====================
const UPSTREAM_PRIMARY = 'https://bu0eg1tdzu.cloudflare-gateway.com/dns-query';
const UPSTREAM_FALLBACK = 'https://rhpcv957tj.cloudflare-gateway.com/dns-query';
const UPSTREAM_GEO_BYPASS = 'https://dns.quad9.net/dns-query'; // Re-resolve without ECS when geo-block returns loopback
const UPSTREAM_TIMEOUT = 5000;

// Refresh interval for ALL lists (blocklist, allowlists, private TLDs, redirect rules)
const ALL_LISTS_REFRESH_INTERVAL = 3600000; // 1 hour
const LISTS_RETRY_INTERVAL = 60000; // after a failed refresh, retry sooner (previous lists stay in use meanwhile)

const AD_BLOCK_ENABLED = true;
// Binary fingerprint tables (built from blocklists.txt / allowlists.txt by scripts/build_fingerprints.mjs)
const BLOCKLIST_URL = '/rules/blocklists.fp';
const ALLOWLIST_URL = '/rules/allowlists.fp';

const ECS_INJECTION_ENABLED = true;
const ECS_PREFIX_V4 = 24;
const ECS_PREFIX_V6 = 48;

// Block query types early to save Cloudflare Pages requests
const BLOCK_ANY = false;    // TYPE 255 — ANY queries
const BLOCK_AAAA = false;   // TYPE 28  — IPv6 queries
const BLOCK_PTR = false;    // TYPE 12  — Reverse DNS
const BLOCK_HTTPS = false;  // TYPE 65  — HTTPS record queries

// Block private/internal TLDs and router domains
const BLOCK_PRIVATE_TLD = true;
const PRIVATE_TLD_URL = '/rules/private_tlds.txt';

// DNS redirect/rewrite (local CNAME overrides)
const DNS_REDIRECT_ENABLED = true;
const REDIRECT_RULES_URL = '/rules/redirect_rules.txt';

// Dedicated Quad9 Upstream Domains
const QUAD9_UPSTREAM_ENABLED = true;
const QUAD9_UPSTREAM_URL = '/rules/quad9_upstream.txt';

// /debug endpoint — set to true only when needed, false by default to avoid unnecessary requests
const DEBUG_ENABLED = false;

// Pre-compiled regex patterns for performance
const IPV4_MAPPED_REGEX = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i;
const IPV6_VALID_REGEX = /^[0-9a-f:]+$/i;
const IPV6_GROUP_REGEX = /^[0-9a-f]+$/i;

// ==================== FINGERPRINT SET ====================
// Sorted 64-bit domain fingerprints (8 bytes/domain), stored little-endian and read as (hi, lo) uint32 pairs, so
// lookups never allocate BigInts. Loading = wrapping the downloaded buffer (no parsing, no index building).
// File layout ('FPRT' v2), written by scripts/build_fingerprints.mjs:
//   header (16 bytes): magic u32 | version u8 | reserved u8 | reserved u16 | count u32 | indexBits u32
//   data: `count` sorted fingerprints
//   prefix index (only when indexBits > 0): (2^indexBits + 1) x u32, index[b] = first position whose top bits >= b
// A file that is truncated, of another version or has an inconsistent index is rejected (throws), so the caller
// keeps the previous list. hashDomain() must stay identical to scripts/build_fingerprints.mjs.
const FPRT_MAGIC = 0x54525046;
const FPRT_HEADER_SIZE = 16;
const FPRT_VERSION = 2;
const FPRT_INDEX_MIN_BITS = 10, FPRT_INDEX_MAX_BITS = 18;
const FNV_PRIME_1 = 16777619, FNV_SEED_1 = 2166136261;
const HASH_PRIME_2 = 2246822519, HASH_SEED_2 = 2654435769;

// hashDomain() returns the high 32 bits and leaves the low 32 bits in fpLo (synchronous, so no interleaving).
let fpLo = 0;
function hashDomain(domain) {
  let h1 = FNV_SEED_1, h2 = HASH_SEED_2;
  for (let i = 0; i < domain.length; i++) {
    const c = domain.charCodeAt(i);
    h1 = Math.imul(h1 ^ (c & 0xff), FNV_PRIME_1);
    h2 = Math.imul(h2 ^ ((c >>> 8) ^ (c & 0xff)), HASH_PRIME_2);
  }
  let m = h2 ^ (h2 >>> 16);
  m = Math.imul(m, HASH_PRIME_2);
  fpLo = (m ^ (m >>> 13)) >>> 0;
  return h1 >>> 0;
}

// table[b] must be the first position whose top bits are >= b. Checked exactly for ~512 evenly spaced buckets plus
// the structural invariants (table[0] = 0, table[last] = count): a wrong or truncated index fails almost every
// bucket. Checking all 2^bits buckets costs about as much as building the index (~7 ms on a cold isolate,
// measured), which would defeat shipping it precomputed.
function isValidPrefixIndex(table, bits, words, n) {
  const size = 1 << bits, shift = 32 - bits;
  if (table[0] !== 0 || table[size] !== n) return false;
  const step = Math.max(1, size >>> 9);
  for (let b = 1; b < size; b += step) {
    if (!isValidBucket(table, words, n, shift, b)) return false;
  }
  return isValidBucket(table, words, n, shift, size - 1);
}

function isValidBucket(table, words, n, shift, b) {
  const i = table[b];
  if (i < table[b - 1] || i > n) return false;
  if (i < n && (words[2 * i + 1] >>> shift) < b) return false;
  if (i > 0 && (words[2 * (i - 1) + 1] >>> shift) >= b) return false;
  return true;
}

class FingerprintSet {
  // words: Uint32Array of count*2 (lo, hi pairs, sorted by 64-bit value); indexTable/indexBits: optional prefix index
  constructor(words, count, indexTable, indexBits) {
    this.words = words;
    this.size = count;
    this.indexTable = indexTable;
    this.indexShift = indexTable ? 32 - indexBits : 0;
  }

  static empty() { return new FingerprintSet(new Uint32Array(0), 0, null, 0); }

  static fromBuffer(buffer) {
    let buf = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    if (buf.byteLength < FPRT_HEADER_SIZE) throw new Error('fingerprint: header too short');
    if (buf.byteOffset % 4 !== 0) buf = buf.slice(); // Uint32Array views need 4-byte alignment
    const view = new DataView(buf.buffer, buf.byteOffset, FPRT_HEADER_SIZE);
    if (view.getUint32(0, true) !== FPRT_MAGIC) throw new Error('fingerprint: bad magic');
    if (view.getUint8(4) !== FPRT_VERSION) throw new Error('fingerprint: unsupported version');
    const count = view.getUint32(8, true);
    const bits = view.getUint32(12, true);
    const dataEnd = FPRT_HEADER_SIZE + count * 8;
    if (buf.byteLength < dataEnd) throw new Error('fingerprint: truncated');
    const words = new Uint32Array(buf.buffer, buf.byteOffset + FPRT_HEADER_SIZE, count * 2);

    let table = null;
    if (bits !== 0) {
      if (bits < FPRT_INDEX_MIN_BITS || bits > FPRT_INDEX_MAX_BITS) throw new Error('fingerprint: bad index size');
      const entries = (1 << bits) + 1;
      if (buf.byteLength < dataEnd + entries * 4) throw new Error('fingerprint: truncated index');
      table = new Uint32Array(buf.buffer, buf.byteOffset + dataEnd, entries);
      if (!isValidPrefixIndex(table, bits, words, count)) throw new Error('fingerprint: invalid index');
    }
    return new FingerprintSet(words, count, table, bits);
  }

  // Lookup by precomputed (hi, lo) so one hash can be reused across several sets
  hasHL(hi, lo) {
    let low = 0, high = this.size - 1;
    if (high < 0) return false;
    if (this.indexTable !== null) {
      const b = hi >>> this.indexShift;
      low = this.indexTable[b];
      high = this.indexTable[b + 1] - 1;
    }
    const w = this.words;
    while (low <= high) {
      const mid = (low + high) >>> 1;
      const h = w[2 * mid + 1];
      if (h < hi) low = mid + 1;
      else if (h > hi) high = mid - 1;
      else {
        const l = w[2 * mid];
        if (l === lo) return true;
        if (l < lo) low = mid + 1; else high = mid - 1;
      }
    }
    return false;
  }

  has(domain) {
    const hi = hashDomain(domain);
    return this.hasHL(hi, fpLo);
  }
}

// ==================== STATE ====================
let adBlocklist = FingerprintSet.empty();
let adAllowlist = FingerprintSet.empty();
let privateTlds = new Set();
let redirectRules = new Map(); // domain → target domain
let quad9UpstreamDomains = new Set();
let blocklistLastFetch = 0; // last time ALL enabled lists were refreshed successfully
let blocklistNextRefresh = 0;
let blocklistPromise = null;
let blocklistsFetched = false; // Track if lists have been fetched at least once

// ==================== AD BLOCK ====================
// Fetch helpers return null on ANY failure (network, timeout, non-2xx, HTML fallback page, corrupt file) so the
// caller keeps the previous list. An empty-but-valid list is NOT a failure (e.g. a rules file with only comments).
const HTML_PAGE_RE = /^\s*<(?:!doctype|html)/i; // static hosts may answer a missing file with 200 + index.html

async function fetchRulesText(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(15000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const text = await res.text();
  if (HTML_PAGE_RE.test(text)) throw new Error('unexpected HTML response');
  return text;
}

async function fetchList(url) {
  try {
    const text = await fetchRulesText(url);
    const domains = new Set();
    for (const line of text.split('\n')) {
      const d = line.trim();
      if (d && !d.startsWith('#') && !d.startsWith('!')) domains.add(d);
    }
    return domains;
  } catch { return null; }
}

async function fetchFingerprints(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(15000) });
    if (!res.ok) return null;
    return FingerprintSet.fromBuffer(await res.arrayBuffer()); // throws on HTML/corrupt/truncated data
  } catch { return null; }
}

async function fetchRedirectRules(url) {
  try {
    const text = await fetchRulesText(url);
    const rules = new Map();
    for (const line of text.split('\n')) {
      const d = line.trim();
      if (!d || d.startsWith('#') || d.startsWith('!')) continue;
      const parts = d.split(/\s+/);
      if (parts.length === 2) rules.set(parts[0].toLowerCase(), parts[1].toLowerCase());
    }
    return rules;
  } catch { return null; }
}

async function refreshBlocklists(baseUrl) {
  // Skip refresh if already fetched at least once AND it is not yet time (1h after success, 1min after failure)
  if (blocklistsFetched && Date.now() < blocklistNextRefresh) return;

  if (blocklistPromise) return blocklistPromise;

  blocklistPromise = (async () => {
    try {
      const bUrl = new URL(BLOCKLIST_URL, baseUrl).toString();
      const aUrl = new URL(ALLOWLIST_URL, baseUrl).toString();
      const pUrl = new URL(PRIVATE_TLD_URL, baseUrl).toString();
      const rUrl = new URL(REDIRECT_RULES_URL, baseUrl).toString();
      const qUrl = new URL(QUAD9_UPSTREAM_URL, baseUrl).toString();

      const [block, allow, privateList, redirRules, quad9List] = await Promise.all([
        AD_BLOCK_ENABLED ? fetchFingerprints(bUrl) : null,
        AD_BLOCK_ENABLED ? fetchFingerprints(aUrl) : null,
        BLOCK_PRIVATE_TLD ? fetchList(pUrl) : null,
        DNS_REDIRECT_ENABLED ? fetchRedirectRules(rUrl) : null,
        QUAD9_UPSTREAM_ENABLED ? fetchList(qUrl) : null
      ]);

      // A failed fetch (null) never replaces a list already in memory. Block/allow lists are swapped as a pair.
      let allOk = true;
      if (AD_BLOCK_ENABLED) {
        if (block && allow) { adBlocklist = block; adAllowlist = allow; } else allOk = false;
      }
      if (BLOCK_PRIVATE_TLD) { if (privateList) privateTlds = privateList; else allOk = false; }
      if (DNS_REDIRECT_ENABLED) { if (redirRules) redirectRules = redirRules; else allOk = false; }
      if (QUAD9_UPSTREAM_ENABLED) { if (quad9List) quad9UpstreamDomains = quad9List; else allOk = false; }

      const now = Date.now();
      if (allOk) blocklistLastFetch = now;
      blocklistNextRefresh = now + (allOk ? ALL_LISTS_REFRESH_INTERVAL : LISTS_RETRY_INTERVAL);
      blocklistsFetched = true; // first attempt done: later requests refresh in the background instead of waiting
    } finally { blocklistPromise = null; }
  })();

  return blocklistPromise;
}

// Extract QTYPE from first question section
function extractQtype(buf) {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return null;
    const qd = (v[4] << 8) | v[5];
    if (qd === 0) return null;
    let off = 12;
    while (off < v.length) {
      const len = v[off];
      if (len === 0) { off++; break; }
      if ((len & 0xC0) === 0xC0) { off += 2; break; }
      off += len + 1;
    }
    if (off + 2 > v.length) return null;
    return (v[off] << 8) | v[off + 1];
  } catch { return null; }
}

// Build set of blocked query types from config
function getBlockedQtypes() {
  const blocked = new Set();
  if (BLOCK_ANY) blocked.add(255);
  if (BLOCK_AAAA) blocked.add(28);
  if (BLOCK_PTR) blocked.add(12);
  if (BLOCK_HTTPS) blocked.add(65);
  return blocked;
}
const BLOCKED_QTYPES = getBlockedQtypes();

// Parse all question domains
function extractAllDomains(buf) {
  const domains = [];
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return domains;
    const qd = (v[4] << 8) | v[5];
    if (qd === 0) return domains;
    let off = 12;
    for (let q = 0; q < qd; q++) {
      const labels = [];
      while (off < v.length) {
        const len = v[off];
        if (len === 0) { off++; break; }
        if ((len & 0xC0) === 0xC0) { off += 2; break; }
        off++;
        if (off + len > v.length) return domains;
        let label = '';
        for (let i = 0; i < len; i++) label += String.fromCharCode(v[off + i]);
        labels.push(label);
        off += len;
      }
      off += 4; // QTYPE + QCLASS
      if (labels.length > 0) domains.push(labels.join('.').toLowerCase());
    }
  } catch { }
  return domains;
}

function hasLoopbackInAnswer(buf) {
  try {
    const v = new Uint8Array(buf);
    if (v.length < 12) return false;
    const qd = (v[4] << 8) | v[5];
    const an = (v[6] << 8) | v[7];
    if (an === 0) return false;

    let off = 12;
    // Skip Question Section
    for (let i = 0; i < qd; i++) {
      while (off < v.length) {
        const len = v[off];
        if (len === 0) { off++; break; }
        if ((len & 0xC0) === 0xC0) { off += 2; break; }
        off += len + 1;
      }
      off += 4; // Type + Class
    }

    // Parse Answer Section
    for (let i = 0; i < an; i++) {
      // Skip Name (can be compressed)
      while (off < v.length) {
        const len = v[off];
        if (len === 0) { off++; break; }
        if ((len & 0xC0) === 0xC0) { off += 2; break; }
        off += len + 1;
      }
      if (off + 10 > v.length) break;
      const type = (v[off] << 8) | v[off + 1];
      const cls = (v[off + 2] << 8) | v[off + 3];
      const rdlen = (v[off + 8] << 8) | v[off + 9];
      off += 10;
      if (type === 1 && cls === 1 && rdlen === 4) { // Type A, Class IN, Length 4
        if (v[off] === 127 && v[off + 1] === 0 && v[off + 2] === 0 && v[off + 3] === 1) return true;
      }
      off += rdlen;
    }
  } catch { }
  return false;
}

function isDomainBlocked(domain) {
  if (!domain || adBlocklist.size === 0) return false;

  // EXACT MATCH ONLY. Hash once, check the blocklist first (most queries are not in it, so the allowlist
  // lookup is skipped); allowlist keeps priority: blocked = in blocklist AND NOT in allowlist.
  const hi = hashDomain(domain), lo = fpLo;
  return adBlocklist.hasHL(hi, lo) && !adAllowlist.hasHL(hi, lo);
}

// Check if domain matches private TLD list (suffix match)
function isDomainPrivate(domain) {
  if (!domain || privateTlds.size === 0) return false;

  // Exact match (e.g. query for "localhost" or "192.168.1.1")
  if (privateTlds.has(domain)) return true;

  // Suffix match: efficient with substring + indexOf
  let pos = 0;
  while ((pos = domain.indexOf('.', pos)) !== -1) {
    if (privateTlds.has(domain.substring(pos + 1))) return true;
    pos++; // Move past the dot
  }

  return false;
}

// Check if domain matches Quad9 upstream list (suffix match including subdomains)
function isQuad9Domain(domain) {
  if (!domain || quad9UpstreamDomains.size === 0) return false;
  if (quad9UpstreamDomains.has(domain)) return true;
  let pos = 0;
  while ((pos = domain.indexOf('.', pos)) !== -1) {
    if (quad9UpstreamDomains.has(domain.substring(pos + 1))) return true;
    pos++;
  }
  return false;
}

// Build NXDOMAIN response (RCODE=3) - Domain does not exist
// Mirrors query flags (Opcode, AA, TC, RD) per RFC 1035
function buildNxdomain(query) {
  const v = new Uint8Array(query);
  if (v.length < 12) {
    // Malformed query → SERVFAIL
    const sf = new Uint8Array(12);
    sf[2] = 0x84; sf[3] = 0x82; // QR=1, Opcode=0, AA=1, TC=0, RD=0, RA=1, RCODE=2
    return sf.buffer;
  }
  let qEnd = 12;
  while (qEnd < v.length) {
    const len = v[qEnd];
    if (len === 0) { qEnd++; break; }
    if ((len & 0xC0) === 0xC0) { qEnd += 2; break; }
    qEnd += len + 1;
  }
  qEnd += 4; // QTYPE + QCLASS
  const res = new Uint8Array(qEnd);
  res.set(v.slice(0, qEnd));
  res[2] = 0x80 | (v[2] & 0x7F); // QR=1, mirror Opcode/AA/TC/RD from query
  res[3] = 0x80 | 0x03;           // RA=1, RCODE=3 (NXDOMAIN)
  res[4] = 0; res[5] = 1; // QDCOUNT=1
  res[6] = 0; res[7] = 0; // ANCOUNT=0
  res[8] = 0; res[9] = 0; // NSCOUNT=0
  res[10] = 0; res[11] = 0; // ARCOUNT=0
  return res.buffer;
}

// NODATA response: RCODE=0 (NOERROR), ANCOUNT=0 — domain exists but no records of this type
function buildNodata(query) {
  const v = new Uint8Array(query);
  if (v.length < 12) {
    const sf = new Uint8Array(12);
    sf[2] = 0x84; sf[3] = 0x80;
    return sf.buffer;
  }
  let qEnd = 12;
  while (qEnd < v.length) {
    const len = v[qEnd];
    if (len === 0) { qEnd++; break; }
    if ((len & 0xC0) === 0xC0) { qEnd += 2; break; }
    qEnd += len + 1;
  }
  qEnd += 4;
  const res = new Uint8Array(qEnd);
  res.set(v.slice(0, qEnd));
  res[2] = 0x80 | (v[2] & 0x7F); // QR=1, mirror flags
  res[3] = 0x80;                  // RA=1, RCODE=0 (NOERROR)
  res[4] = 0; res[5] = 1;
  res[6] = 0; res[7] = 0; // ANCOUNT=0
  res[8] = 0; res[9] = 0;
  res[10] = 0; res[11] = 0;
  return res.buffer;
}

function buildServfail(query) {
  const v = new Uint8Array(query);
  if (v.length < 12) {
    const sf = new Uint8Array(12);
    sf[2] = 0x84; sf[3] = 0x82; // QR=1, AA=1, RA=1, RCODE=2
    return sf.buffer;
  }
  let qEnd = 12;
  while (qEnd < v.length) {
    const len = v[qEnd];
    if (len === 0) { qEnd++; break; }
    if ((len & 0xC0) === 0xC0) { qEnd += 2; break; }
    qEnd += len + 1;
  }
  qEnd += 4;
  const res = new Uint8Array(qEnd);
  res.set(v.slice(0, qEnd));
  res[2] = 0x80 | (v[2] & 0x7F); // QR=1, mirror Opcode/AA/TC/RD
  res[3] = 0x80 | 0x02;           // RA=1, RCODE=2 (SERVFAIL)
  res[4] = 0; res[5] = 1;
  res[6] = 0; res[7] = 0;
  res[8] = 0; res[9] = 0;
  res[10] = 0; res[11] = 0;
  return res.buffer;
}

// ==================== ECS INJECTION ====================
// Inject EDNS Client Subnet (ECS) into DNS query per RFC 7871
// Adds client subnet info for geo-optimized CDN responses
function injectECS(query, clientIP) {
  if (!ECS_INJECTION_ENABLED || !clientIP || clientIP === 'unknown') return query;
  try {
    const v = new Uint8Array(query);
    if (v.length < 12) return query;

    // Strip existing OPT records
    const clean = stripOPT(v);

    // Handle IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)
    const ipv4Mapped = clientIP.match(IPV4_MAPPED_REGEX);
    if (ipv4Mapped) clientIP = ipv4Mapped[1];

    // Build ECS data
    let family, prefixLen, addrBytes;
    if (clientIP.includes(':')) {
      family = 2; prefixLen = ECS_PREFIX_V6;
      const allBytes = ipv6ToBytes(clientIP);
      if (!allBytes) return query; // Invalid IPv6 address, skip ECS injection
      const byteLen = Math.ceil(prefixLen / 8);
      addrBytes = allBytes.slice(0, byteLen);
    } else {
      family = 1; prefixLen = ECS_PREFIX_V4;
      const parts = clientIP.split('.');
      if (parts.length !== 4) return query;
      const byteLen = Math.ceil(prefixLen / 8);
      addrBytes = parts.slice(0, byteLen).map(Number);
    }

    // Mask unused trailing bits per RFC 7871 (e.g., /24 prefix → mask last byte)
    if (addrBytes.length > 0 && prefixLen % 8 !== 0) {
      const maskBits = prefixLen % 8;
      const mask = (0xFF << (8 - maskBits)) & 0xFF;
      addrBytes[addrBytes.length - 1] &= mask;
    }

    const ecsLen = 4 + addrBytes.length;
    const ecs = new Uint8Array(4 + ecsLen);
    ecs[0] = 0; ecs[1] = 8; // option code 8 (ECS)
    ecs[2] = (ecsLen >> 8) & 0xFF; ecs[3] = ecsLen & 0xFF;
    ecs[4] = (family >> 8) & 0xFF; ecs[5] = family & 0xFF;
    ecs[6] = prefixLen; ecs[7] = 0; // scope = 0
    for (let i = 0; i < addrBytes.length; i++) ecs[8 + i] = addrBytes[i];

    // OPT record
    const opt = new Uint8Array(11 + ecs.length);
    opt[0] = 0; // root
    opt[1] = 0; opt[2] = 41; // type OPT
    opt[3] = 16; opt[4] = 0; // UDP 4096
    opt[5] = 0; opt[6] = 0; opt[7] = 0; opt[8] = 0; // ext RCODE
    opt[9] = (ecs.length >> 8) & 0xFF; opt[10] = ecs.length & 0xFF;
    opt.set(ecs, 11);

    // Increment ARCOUNT to account for new OPT record
    const currentArCount = (clean[10] << 8) | clean[11];
    const newArCount = currentArCount + 1;

    const result = new Uint8Array(clean.length + opt.length);
    result.set(clean);
    result.set(opt, clean.length);
    result[10] = (newArCount >> 8) & 0xFF;
    result[11] = newArCount & 0xFF;
    return result.buffer;
  } catch { return query; }
}

// Strip existing OPT (EDNS) records from DNS query
// Validates rdata bounds and correctly rebuilds ARCOUNT
function stripOPT(view) {
  let off = 12;
  const qd = (view[4] << 8) | view[5];
  for (let i = 0; i < qd && off < view.length; i++) {
    while (off < view.length) {
      const l = view[off];
      if (l === 0) { off++; break; }
      if ((l & 0xC0) === 0xC0) { off += 2; break; }
      off += l + 1;
    }
    off += 4;
  }
  const an = (view[6] << 8) | view[7];
  const ns = (view[8] << 8) | view[9];
  for (let i = 0; i < an + ns && off < view.length; i++) {
    while (off < view.length) {
      const l = view[off];
      if (l === 0) { off++; break; }
      if ((l & 0xC0) === 0xC0) { off += 2; break; }
      off += l + 1;
    }
    if (off + 10 > view.length) break;
    off += 10 + ((view[off + 8] << 8) | view[off + 9]);
  }
  // Parse AR section: iterate each record, keep non-OPT, drop TYPE=41
  const ar = (view[10] << 8) | view[11];
  let arOff = off;
  const keptRecords = [];
  for (let i = 0; i < ar && arOff < view.length; i++) {
    const recStart = arOff;
    // Skip Name
    while (arOff < view.length) {
      const l = view[arOff];
      if (l === 0) { arOff++; break; }
      if ((l & 0xC0) === 0xC0) { arOff += 2; break; }
      arOff += l + 1;
    }
    if (arOff + 10 > view.length) break;
    const type = (view[arOff] << 8) | view[arOff + 1];
    const rdlen = (view[arOff + 8] << 8) | view[arOff + 9];
    // Validate rdata length fits within buffer bounds
    if (arOff + 10 + rdlen > view.length) break;
    arOff += 10 + rdlen;
    if (type !== 41) {
      keptRecords.push(view.subarray(recStart, arOff));
    }
  }
  // Rebuild buffer without OPT records
  let totalLen = off;
  for (const rec of keptRecords) totalLen += rec.length;
  const r = new Uint8Array(totalLen);
  r.set(view.subarray(0, off));
  let writeOff = off;
  for (const rec of keptRecords) {
    r.set(rec, writeOff);
    writeOff += rec.length;
  }
  // Set ARCOUNT to number of kept additional records (excluding removed OPT)
  r[10] = (keptRecords.length >> 8) & 0xFF;
  r[11] = keptRecords.length & 0xFF;
  return r;
}

// Convert IPv6 address string to 16-byte array
// Validates format, handles :: compression, rejects invalid input
function ipv6ToBytes(ip) {
  try {
    if (!ip || typeof ip !== 'string') return null;
    if (!IPV6_VALID_REGEX.test(ip)) return null;

    const halves = ip.split('::');
    if (halves.length > 2) return null; // Multiple :: is invalid

    const left = halves[0] ? halves[0].split(':').filter(x => x) : [];
    const right = halves.length > 1 && halves[1] ? halves[1].split(':').filter(x => x) : [];
    const totalGroups = left.length + right.length;
    if (totalGroups > 8) return null;

    // Validate each group
    for (const g of [...left, ...right]) {
      if (g.length > 4 || !IPV6_GROUP_REGEX.test(g)) return null;
    }

    const missing = 8 - totalGroups;
    const full = [...left, ...Array(missing).fill('0'), ...right];
    const bytes = [];
    for (const s of full) {
      const v = parseInt(s || '0', 16);
      if (isNaN(v)) return null;
      bytes.push((v >> 8) & 0xFF, v & 0xFF);
    }
    return bytes;
  } catch { return null; }
}

// ==================== DNS REDIRECT ====================
function encodeDomainName(domain) {
  if (!domain || domain === '.') return new Uint8Array([0]);
  const parts = domain.replace(/\.$/, '').split('.');
  let totalLen = 0;
  for (const p of parts) totalLen += p.length + 1;
  const buf = new Uint8Array(totalLen + 1);
  let off = 0;
  for (const p of parts) {
    buf[off++] = p.length;
    for (let i = 0; i < p.length; i++) buf[off++] = p.charCodeAt(i);
  }
  buf[off++] = 0;
  return buf;
}

function decodeName(v, startOff) {
  let labels = [];
  let curr = startOff;
  let jumped = false;
  let nextOff = -1;
  let depth = 0;
  while (depth < 20 && curr < v.length) {
    const b = v[curr];
    if (b === 0) {
      if (!jumped) nextOff = curr + 1;
      curr++;
      break;
    }
    if ((b & 0xC0) === 0xC0) {
      if (curr + 1 >= v.length) break;
      const ptr = ((b & 0x3F) << 8) | v[curr + 1];
      if (!jumped) nextOff = curr + 2;
      jumped = true;
      curr = ptr;
      depth++;
    } else {
      const l = v[curr++];
      if (curr + l > v.length) break;
      let label = "";
      for (let i = 0; i < l; i++) label += String.fromCharCode(v[curr++]);
      labels.push(label);
    }
  }
  return { name: labels.length === 0 ? "." : labels.join('.'), nextOff: jumped ? nextOff : curr };
}

function rewriteQname(query, targetDomain) {
  const v = new Uint8Array(query);
  if (v.length < 12) return query;
  let qnameEnd = 12;
  while (qnameEnd < v.length) {
    const len = v[qnameEnd];
    if (len === 0) { qnameEnd++; break; }
    if ((len & 0xC0) === 0xC0) { qnameEnd += 2; break; }
    qnameEnd += len + 1;
  }
  const targetWire = encodeDomainName(targetDomain);
  const afterQname = v.subarray(qnameEnd);
  const result = new Uint8Array(12 + targetWire.length + afterQname.length);
  result.set(v.subarray(0, 12));
  result.set(targetWire, 12);
  result.set(afterQname, 12 + targetWire.length);
  return result.buffer;
}

function buildRedirectResponse(originalQuery, upstreamResponse, originalDomain, targetDomain) {
  const uv = new Uint8Array(upstreamResponse);
  const qv = new Uint8Array(originalQuery);
  if (uv.length < 12 || qv.length < 12) return upstreamResponse;

  let uOff = 12;
  const uQd = (uv[4] << 8) | uv[5];
  for (let i = 0; i < uQd; i++) {
    uOff = decodeName(uv, uOff).nextOff + 4;
  }

  const anCount = (uv[6] << 8) | uv[7];
  const ansRecords = [];
  for (let i = 0; i < anCount && uOff < uv.length; i++) {
    const dn = decodeName(uv, uOff);
    uOff = dn.nextOff;
    if (uOff + 10 > uv.length) break;
    const type = (uv[uOff] << 8) | uv[uOff + 1];
    const cls = (uv[uOff + 2] << 8) | uv[uOff + 3];
    const ttl = ((uv[uOff + 4] << 24) | (uv[uOff + 5] << 16) | (uv[uOff + 6] << 8) | uv[uOff + 7]) >>> 0;
    const rdlen = (uv[uOff + 8] << 8) | uv[uOff + 9];
    uOff += 10;
    if (uOff + rdlen > uv.length) break;

    let rdata = uv.slice(uOff, uOff + rdlen);
    if (type === 5 || type === 2 || type === 12) { // CNAME, NS, PTR
      rdata = encodeDomainName(decodeName(uv, uOff).name);
    } else if (type === 15) { // MX
      const pref = uv.slice(uOff, uOff + 2);
      const name = encodeDomainName(decodeName(uv, uOff + 2).name);
      const combined = new Uint8Array(2 + name.length);
      combined.set(pref); combined.set(name, 2);
      rdata = combined;
    } else if (type === 33) { // SRV
      const fixed = uv.slice(uOff, uOff + 6);
      const name = encodeDomainName(decodeName(uv, uOff + 6).name);
      const combined = new Uint8Array(6 + name.length);
      combined.set(fixed); combined.set(name, 6);
      rdata = combined;
    }
    ansRecords.push({ type, cls, ttl, rdata });
    uOff += rdlen;
  }

  let oQEnd = 12;
  oQEnd = decodeName(qv, 12).nextOff + 4;

  const targetWire = encodeDomainName(targetDomain);
  const cnameSize = 2 + 10 + targetWire.length;
  let ansSize = 0;
  for (const rec of ansRecords) ansSize += targetWire.length + 10 + rec.rdata.length;

  const res = new Uint8Array(oQEnd + cnameSize + ansSize);
  res.set(qv.subarray(0, oQEnd));
  res[2] = 0x80 | (qv[2] & 0x7F);
  res[3] = uv[3];
  res[4] = 0; res[5] = 1;
  const newAnCount = 1 + ansRecords.length;
  res[6] = (newAnCount >> 8) & 0xFF;
  res[7] = newAnCount & 0xFF;
  res[8] = 0; res[9] = 0;
  res[10] = 0; res[11] = 0;

  let off = oQEnd;
  res[off++] = 0xC0; res[off++] = 0x0C; // Pointer to original query name
  res[off++] = 0x00; res[off++] = 0x05; // TYPE CNAME
  res[off++] = 0x00; res[off++] = 0x01; // CLASS IN
  res[off++] = 0x00; res[off++] = 0x00;
  res[off++] = 0x01; res[off++] = 0x2C; // TTL 300
  res[off++] = (targetWire.length >> 8) & 0xFF;
  res[off++] = targetWire.length & 0xFF;
  res.set(targetWire, off); off += targetWire.length;

  for (const rec of ansRecords) {
    res.set(targetWire, off); off += targetWire.length;
    res[off++] = (rec.type >> 8) & 0xFF; res[off++] = rec.type & 0xFF;
    res[off++] = (rec.cls >> 8) & 0xFF; res[off++] = rec.cls & 0xFF;
    res[off++] = (rec.ttl >> 24) & 0xFF; res[off++] = (rec.ttl >> 16) & 0xFF;
    res[off++] = (rec.ttl >> 8) & 0xFF; res[off++] = rec.ttl & 0xFF;
    res[off++] = (rec.rdata.length >> 8) & 0xFF; res[off++] = rec.rdata.length & 0xFF;
    res.set(rec.rdata, off); off += rec.rdata.length;
  }
  return res.buffer;
}


// ==================== DNS FORWARDING ====================
async function forwardQuery(query, upstream) {
  const res = await fetch(upstream, {
    method: 'POST',
    headers: { 'Content-Type': 'application/dns-message', 'Accept': 'application/dns-message' },
    body: query,
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT)
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return await res.arrayBuffer();
}

// Resolve DNS query with fallback and geo-bypass logic
// Returns SERVFAIL on upstream errors, NXDOMAIN for geo-blocked domains
async function resolveQuery(query, clientIP) {
  const processed = injectECS(query, clientIP);
  let result;
  try {
    result = await forwardQuery(processed, UPSTREAM_PRIMARY);
  } catch {
    try {
      result = await forwardQuery(processed, UPSTREAM_FALLBACK);
    } catch {
      // Both primary and fallback upstream failed
      return buildServfail(query);
    }
  }

  // If response contains 127.0.0.1, re-resolve via geo-bypass upstream (without ECS geo-lock)
  if (result && hasLoopbackInAnswer(result)) {
    try {
      const respQuad9 = await forwardQuery(processed, UPSTREAM_GEO_BYPASS);
      if (!hasLoopbackInAnswer(respQuad9)) return respQuad9;
      // Quad9 success nhưng vẫn có loopback → geo-block thực sự
      return buildNxdomain(query);
    } catch {
      // Quad9 upstream failed (timeout or network error)
      return buildServfail(query);
    }
  }

  return result;
}

// ==================== HELPERS ====================
// Ensure blocklists are loaded (await on first load, background refresh after)
async function ensureBlocklistsLoaded(url, context) {
  if (!blocklistsFetched) {
    // First time: await to ensure lists are loaded
    await refreshBlocklists(url);
  } else if (context) {
    // Already fetched: background refresh only
    context.waitUntil(refreshBlocklists(url));
  }
}

// ==================== HANDLERS ====================
async function handleDNSQuery(request, context) {
  const clientIP = request.headers.get('CF-Connecting-IP') || 'unknown';
  const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Accept' };

  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

  let query;
  if (request.method === 'POST') {
    query = await request.arrayBuffer();
  } else if (request.method === 'GET') {
    const dns = new URL(request.url).searchParams.get('dns');
    if (!dns) return new Response('Missing dns parameter', { status: 400, headers: cors });
    const b64 = dns.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '=='.slice(0, (4 - b64.length % 4) % 4);
    query = Uint8Array.from(atob(padded), c => c.charCodeAt(0)).buffer;
  } else {
    return new Response('Method not allowed', { status: 405, headers: cors });
  }

  // Block unwanted query types early to save upstream requests
  if (BLOCKED_QTYPES.size > 0) {
    const qtype = extractQtype(query);
    if (qtype !== null && BLOCKED_QTYPES.has(qtype)) {
      return new Response(buildNodata(query), {
        headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Blocked-Type': String(qtype) }
      });
    }
  }

  // Load data if any domain-based filter is enabled
  if (AD_BLOCK_ENABLED || BLOCK_PRIVATE_TLD || DNS_REDIRECT_ENABLED || QUAD9_UPSTREAM_ENABLED) {
    await ensureBlocklistsLoaded(request.url, context);

    // Parse domains once for both filters
    const domains = extractAllDomains(query);
    for (const domain of domains) {
      if (!domain) continue;

      // Quad9 Dedicated Upstream
      if (QUAD9_UPSTREAM_ENABLED && isQuad9Domain(domain)) {
        try {
          const processed = injectECS(query, clientIP);
          const data = await forwardQuery(processed, UPSTREAM_GEO_BYPASS);
          return new Response(data, {
            headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Upstream': 'Quad9' }
          });
        } catch {
          return new Response(buildServfail(query), {
            headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Upstream': 'Quad9-Failed' }
          });
        }
      }

      // Private TLD check (NXDOMAIN)
      if (BLOCK_PRIVATE_TLD && isDomainPrivate(domain)) {
        return new Response(buildNxdomain(query), {
          headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Blocked-Private': domain }
        });
      }

      // Ad block check (NXDOMAIN)
      if (AD_BLOCK_ENABLED && isDomainBlocked(domain)) {
        return new Response(buildNxdomain(query), {
          headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Blocked': domain }
        });
      }

      // DNS redirect: rewrite QNAME, forward to upstream, rebuild response with CNAME + answers
      if (DNS_REDIRECT_ENABLED && redirectRules.has(domain)) {
        const targetDomain = redirectRules.get(domain);
        try {
          const rewritten = rewriteQname(query, targetDomain);
          const upstreamData = await resolveQuery(rewritten, clientIP);
          const redirected = buildRedirectResponse(query, upstreamData, domain, targetDomain);
          return new Response(redirected, {
            headers: { ...cors, 'Content-Type': 'application/dns-message', 'X-Redirected': `${domain} -> ${targetDomain}` }
          });
        } catch {
          // Redirect failed, fall through to normal resolution
        }
      }
    }
  }

  // Forward to upstream
  try {
    const data = await resolveQuery(query, clientIP);
    return new Response(data, {
      headers: { ...cors, 'Content-Type': 'application/dns-message' }
    });
  } catch {
    return new Response('Upstream error', { status: 502, headers: cors });
  }
}

// ==================== ROUTING ====================
async function handleRequest(request, context) {
  const path = new URL(request.url).pathname;

  if (path === '/dns-query') return handleDNSQuery(request, context);

  if (path === '/debug') {
    if (!DEBUG_ENABLED) return new Response('Not Found', { status: 404 });
    if (AD_BLOCK_ENABLED || BLOCK_PRIVATE_TLD || DNS_REDIRECT_ENABLED) {
      await ensureBlocklistsLoaded(request.url, context);
    }
    return new Response(JSON.stringify({
      upstreams: { primary: UPSTREAM_PRIMARY, fallback: UPSTREAM_FALLBACK, geoBypass: UPSTREAM_GEO_BYPASS },
      adBlock: { enabled: AD_BLOCK_ENABLED, blocklist: adBlocklist.size, allowlist: adAllowlist.size, lastFetch: blocklistLastFetch ? new Date(blocklistLastFetch).toISOString() : 'never' },
      ecs: { enabled: ECS_INJECTION_ENABLED, prefixV4: `/${ECS_PREFIX_V4}`, prefixV6: `/${ECS_PREFIX_V6}` },
      blockedTypes: { ANY: BLOCK_ANY, AAAA: BLOCK_AAAA, PTR: BLOCK_PTR, HTTPS: BLOCK_HTTPS },
      privateTld: { enabled: BLOCK_PRIVATE_TLD, entries: privateTlds.size },
      dnsRedirect: { enabled: DNS_REDIRECT_ENABLED, rules: redirectRules.size },
      quad9Upstream: { enabled: QUAD9_UPSTREAM_ENABLED, entries: quad9UpstreamDomains.size }
    }, null, 2), { headers: { 'Content-Type': 'application/json' } });
  }

  if (path === '/apple') {
    const host = new URL(request.url).hostname;
    const dohUrl = `https://${host}/dns-query`;
    const uuid1 = crypto.randomUUID();
    const uuid2 = crypto.randomUUID();
    const uuid3 = crypto.randomUUID();
    const profile = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>DNSSettings</key>
            <dict>
                <key>DNSProtocol</key>
                <string>HTTPS</string>
                <key>ServerURL</key>
                <string>${dohUrl}</string>
            </dict>
            <key>PayloadDescription</key>
            <string>Configures device to use Serverless Edge DNS Gateway</string>
            <key>PayloadDisplayName</key>
            <string>Serverless Edge DNS Gateway</string>
            <key>PayloadIdentifier</key>
            <string>com.cloudflare.${uuid1}.dnsSettings.managed</string>
            <key>PayloadType</key>
            <string>com.apple.dnsSettings.managed</string>
            <key>PayloadUUID</key>
            <string>${uuid3}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>ProhibitDisablement</key>
            <false/>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>This profile enables encrypted DNS (DNS over HTTPS) on iOS, iPadOS, and macOS devices.</string>
    <key>PayloadDisplayName</key>
    <string>Serverless Edge DNS Gateway - ${host}</string>
    <key>PayloadIdentifier</key>
    <string>com.cloudflare.${uuid2}</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>${uuid2}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>`;
    return new Response(profile, {
      headers: {
        'Content-Type': 'application/x-apple-aspen-config',
        'Content-Disposition': `attachment; filename="${host}.mobileconfig"`
      }
    });
  }

  // Unknown route — return 404 (landing page served as static index.html)
  return new Response('Not Found', { status: 404 });
}

export async function onRequest(context) {
  return handleRequest(context.request, context);
}
