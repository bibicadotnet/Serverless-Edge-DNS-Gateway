// Build rules/*.fp (FPRT v2) from rules/*.txt.
// Format (little-endian):
//   header (16 bytes): 'FPRT' magic u32 | version u8 | reserved u8 | reserved u16 | count u32 | indexBits u32
//   data: `count` sorted, de-duplicated 64-bit fingerprints (8 bytes each)
//   prefix index (only when indexBits > 0, i.e. tables >= 65536 entries): (2^indexBits + 1) x u32
//     index[b] = position of the first fingerprint whose top `indexBits` bits are >= b
// The Worker rejects files whose version, length or index do not match (and keeps its previous list).
// hashDomain() MUST stay identical to the one in functions/[[path]].js.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const FNV_PRIME_1 = 16777619, FNV_SEED_1 = 2166136261;
const HASH_PRIME_2 = 2246822519, HASH_SEED_2 = 2654435769;
const FPRT_MAGIC = 0x54525046, FPRT_HEADER_SIZE = 16, FPRT_VERSION = 2;
const FPRT_INDEX_MIN_ENTRIES = 65536, FPRT_INDEX_MIN_BITS = 10, FPRT_INDEX_MAX_BITS = 18;

export function hashDomain(domain) {
  let h1 = FNV_SEED_1, h2 = HASH_SEED_2;
  for (let i = 0; i < domain.length; i++) {
    const c = domain.charCodeAt(i);
    h1 = Math.imul(h1 ^ (c & 0xff), FNV_PRIME_1);
    h2 = Math.imul(h2 ^ ((c >>> 8) ^ (c & 0xff)), HASH_PRIME_2);
  }
  h1 = h1 >>> 0;
  let m = h2 ^ (h2 >>> 16);
  m = Math.imul(m, HASH_PRIME_2);
  m = (m ^ (m >>> 13)) >>> 0;
  return (BigInt(h1) << 32n) | BigInt(m);
}

// words: Uint32Array view over the sorted fingerprints (little-endian: words[2i] = low, words[2i+1] = high)
export function buildPrefixIndex(words, n) {
  if (n < FPRT_INDEX_MIN_ENTRIES) return null;
  const target = Math.floor(n / 4); // ~4 entries per bucket
  let bits = 0;
  while ((1 << (bits + 1)) <= target && bits < FPRT_INDEX_MAX_BITS) bits++;
  if (bits < FPRT_INDEX_MIN_BITS) return null;
  const size = 1 << bits, shift = 32 - bits;
  const table = new Uint32Array(size + 1);
  let curr = 0;
  for (let i = 0; i < n; i++) {
    const b = words[2 * i + 1] >>> shift;
    while (curr < b) { curr++; table[curr] = i; }
  }
  for (let k = curr + 1; k <= size; k++) table[k] = n;
  return { bits, table };
}

export function buildFp(text) {
  const all = [];
  for (const line of text.split('\n')) {
    const d = line.trim();
    if (d && !d.startsWith('#') && !d.startsWith('!')) all.push(hashDomain(d));
  }
  const arr = BigUint64Array.from(all);
  arr.sort();
  let w = 0;
  for (let i = 0; i < arr.length; i++) if (w === 0 || arr[i] !== arr[w - 1]) arr[w++] = arr[i];
  const n = w;

  const words = new Uint32Array(arr.buffer, arr.byteOffset, n * 2);
  const index = buildPrefixIndex(words, n);
  const indexBytes = index ? index.table.byteLength : 0;

  const out = Buffer.alloc(FPRT_HEADER_SIZE + n * 8 + indexBytes);
  out.writeUInt32LE(FPRT_MAGIC, 0);
  out.writeUInt8(FPRT_VERSION, 4);
  out.writeUInt32LE(n, 8);
  out.writeUInt32LE(index ? index.bits : 0, 12);
  Buffer.from(arr.buffer, arr.byteOffset, n * 8).copy(out, FPRT_HEADER_SIZE);
  if (index) Buffer.from(index.table.buffer, index.table.byteOffset, indexBytes).copy(out, FPRT_HEADER_SIZE + n * 8);
  return { buf: out, count: n, indexBits: index ? index.bits : 0 };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const rules = join(dirname(fileURLToPath(import.meta.url)), '..', 'rules');
  for (const name of ['blocklists', 'allowlists']) {
    const { buf, count, indexBits } = buildFp(readFileSync(join(rules, `${name}.txt`), 'utf8'));
    writeFileSync(join(rules, `${name}.fp`), buf);
    console.log(`${name}.fp: ${count} fingerprints, ${buf.length} bytes${indexBits ? `, prefix index ${indexBits} bits` : ''}`);
  }
}
