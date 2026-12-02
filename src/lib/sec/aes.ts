/**
 * AES-128 (FIPS 197) with ECB and CBC modes and PKCS#7 padding, written out for the cryptography labs
 * (the ECB penguin and the padding-oracle attack need block-level access that WebCrypto doesn't give).
 * Verified against the FIPS 197 example vector in tests/. Teaching code: not constant-time.
 */

const SBOX = new Uint8Array(256);
const INV_SBOX = new Uint8Array(256);

(() => {
  // Build the S-box from the multiplicative inverse in GF(2^8) and the affine transform.
  let p = 1;
  let q = 1;
  do {
    p = p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0);
    q ^= q << 1;
    q ^= q << 2;
    q ^= q << 4;
    q &= 0xff;
    if (q & 0x80) q ^= 0x09;
    const x = q ^ ((q << 1) | (q >>> 7)) ^ ((q << 2) | (q >>> 6)) ^ ((q << 3) | (q >>> 5)) ^ ((q << 4) | (q >>> 4));
    SBOX[p] = (x ^ 0x63) & 0xff;
  } while (p !== 1);
  SBOX[0] = 0x63;
  for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;
})();

const xtime = (x: number) => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff;
function mul(a: number, b: number): number {
  let r = 0;
  while (b) {
    if (b & 1) r ^= a;
    a = xtime(a);
    b >>= 1;
  }
  return r;
}

/** Expand a 16-byte key into 11 round keys (176 bytes). */
export function expandKey(key: Uint8Array): Uint8Array {
  if (key.length !== 16) throw new Error('AES-128 needs a 16-byte key');
  const w = new Uint8Array(176);
  w.set(key);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i - 4];
    let t1 = w[i - 3];
    let t2 = w[i - 2];
    let t3 = w[i - 1];
    if (i % 16 === 0) {
      [t0, t1, t2, t3] = [SBOX[t1] ^ rcon, SBOX[t2], SBOX[t3], SBOX[t0]];
      rcon = xtime(rcon);
    }
    w[i] = w[i - 16] ^ t0;
    w[i + 1] = w[i - 15] ^ t1;
    w[i + 2] = w[i - 14] ^ t2;
    w[i + 3] = w[i - 13] ^ t3;
  }
  return w;
}

function addRoundKey(s: Uint8Array, w: Uint8Array, round: number) {
  for (let i = 0; i < 16; i++) s[i] ^= w[round * 16 + i];
}

export function encryptBlock(block: Uint8Array, roundKeys: Uint8Array): Uint8Array {
  const s = Uint8Array.from(block);
  addRoundKey(s, roundKeys, 0);
  for (let round = 1; round <= 10; round++) {
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    // ShiftRows (state is column-major: byte index = row + 4 * column)
    const t = Uint8Array.from(s);
    for (let r = 1; r < 4; r++) for (let c = 0; c < 4; c++) s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
    if (round < 10) {
      for (let c = 0; c < 4; c++) {
        const [a0, a1, a2, a3] = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        s[4 * c] = mul(a0, 2) ^ mul(a1, 3) ^ a2 ^ a3;
        s[4 * c + 1] = a0 ^ mul(a1, 2) ^ mul(a2, 3) ^ a3;
        s[4 * c + 2] = a0 ^ a1 ^ mul(a2, 2) ^ mul(a3, 3);
        s[4 * c + 3] = mul(a0, 3) ^ a1 ^ a2 ^ mul(a3, 2);
      }
    }
    addRoundKey(s, roundKeys, round);
  }
  return s;
}

export function decryptBlock(block: Uint8Array, roundKeys: Uint8Array): Uint8Array {
  const s = Uint8Array.from(block);
  addRoundKey(s, roundKeys, 10);
  for (let round = 9; round >= 0; round--) {
    const t = Uint8Array.from(s);
    for (let r = 1; r < 4; r++) for (let c = 0; c < 4; c++) s[r + 4 * ((c + r) % 4)] = t[r + 4 * c];
    for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]];
    addRoundKey(s, roundKeys, round);
    if (round > 0) {
      for (let c = 0; c < 4; c++) {
        const [a0, a1, a2, a3] = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        s[4 * c] = mul(a0, 14) ^ mul(a1, 11) ^ mul(a2, 13) ^ mul(a3, 9);
        s[4 * c + 1] = mul(a0, 9) ^ mul(a1, 14) ^ mul(a2, 11) ^ mul(a3, 13);
        s[4 * c + 2] = mul(a0, 13) ^ mul(a1, 9) ^ mul(a2, 14) ^ mul(a3, 11);
        s[4 * c + 3] = mul(a0, 11) ^ mul(a1, 13) ^ mul(a2, 9) ^ mul(a3, 14);
      }
    }
  }
  return s;
}

export function pkcs7Pad(data: Uint8Array, block = 16): Uint8Array {
  const n = block - (data.length % block);
  const out = new Uint8Array(data.length + n);
  out.set(data);
  out.fill(n, data.length);
  return out;
}

/** Returns null when the padding is invalid (exactly what a padding oracle leaks). */
export function pkcs7Unpad(data: Uint8Array, block = 16): Uint8Array | null {
  if (!data.length || data.length % block) return null;
  const n = data[data.length - 1];
  if (n < 1 || n > block) return null;
  for (let i = data.length - n; i < data.length; i++) if (data[i] !== n) return null;
  return data.slice(0, data.length - n);
}

export function ecbEncrypt(data: Uint8Array, key: Uint8Array, pad = true): Uint8Array {
  const rk = expandKey(key);
  const input = pad ? pkcs7Pad(data) : data;
  const out = new Uint8Array(input.length);
  for (let i = 0; i + 16 <= input.length; i += 16) out.set(encryptBlock(input.subarray(i, i + 16), rk), i);
  return out;
}

export function cbcEncrypt(data: Uint8Array, key: Uint8Array, iv: Uint8Array, pad = true): Uint8Array {
  const rk = expandKey(key);
  const input = pad ? pkcs7Pad(data) : data;
  const out = new Uint8Array(input.length);
  let prev = iv;
  for (let i = 0; i + 16 <= input.length; i += 16) {
    const x = input.slice(i, i + 16);
    for (let j = 0; j < 16; j++) x[j] ^= prev[j];
    const c = encryptBlock(x, rk);
    out.set(c, i);
    prev = c;
  }
  return out;
}

/** CBC decryption; returns the raw plaintext (padding still attached). */
export function cbcDecryptRaw(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  const rk = expandKey(key);
  const out = new Uint8Array(data.length);
  let prev = iv;
  for (let i = 0; i + 16 <= data.length; i += 16) {
    const c = data.subarray(i, i + 16);
    const p = decryptBlock(c, rk);
    for (let j = 0; j < 16; j++) p[j] ^= prev[j];
    out.set(p, i);
    prev = c;
  }
  return out;
}

/** CTR mode keystream XOR (encrypt and decrypt are the same operation). */
export function ctrXor(data: Uint8Array, key: Uint8Array, nonce: Uint8Array): Uint8Array {
  const rk = expandKey(key);
  const out = new Uint8Array(data.length);
  const counter = new Uint8Array(16);
  counter.set(nonce.subarray(0, 12));
  for (let i = 0, n = 0; i < data.length; i += 16, n++) {
    new DataView(counter.buffer).setUint32(12, n);
    const ks = encryptBlock(counter, rk);
    for (let j = 0; j < 16 && i + j < data.length; j++) out[i + j] = data[i + j] ^ ks[j];
  }
  return out;
}
