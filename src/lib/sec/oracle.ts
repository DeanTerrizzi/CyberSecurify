/**
 * The CBC padding-oracle attack (Vaudenay, 2002): if a server reveals whether a ciphertext's padding is
 * valid, an attacker can decrypt it without the key, one byte at a time, in at most 256 requests per byte.
 */
import { cbcDecryptRaw, cbcEncrypt, pkcs7Unpad } from './aes';

export type Oracle = (iv: Uint8Array, ct: Uint8Array) => boolean;

/** A vulnerable server: decrypts and says only whether the padding was valid. Counts its requests. */
export function makeOracle(key: Uint8Array): { oracle: Oracle; count: () => number } {
  let n = 0;
  return {
    oracle: (iv, ct) => {
      n++;
      return pkcs7Unpad(cbcDecryptRaw(ct, key, iv)) !== null;
    },
    count: () => n,
  };
}

export interface OracleState {
  /** Recovered plaintext bytes (null = not yet known), for the whole message including padding. */
  plain: (number | null)[];
  block: number;
  byte: number;
  done: boolean;
}

/**
 * Recover one byte. `prev` is the ciphertext block before the target (or the IV); `target` is the block
 * being decrypted; `inter` holds intermediate bytes D(target) learned so far.
 */
export function recoverByte(oracle: Oracle, prev: Uint8Array, target: Uint8Array, inter: (number | null)[], j: number): number {
  const pad = 16 - j;
  const forged = new Uint8Array(16);
  for (let k = j + 1; k < 16; k++) forged[k] = (inter[k] as number) ^ pad;
  for (let g = 0; g < 256; g++) {
    forged[j] = g;
    if (!oracle(forged, target)) continue;
    if (j === 15) {
      // Rule out a lucky longer padding (e.g. ...02 02): change the byte before and ask again.
      const check = Uint8Array.from(forged);
      check[14] ^= 0xff;
      if (!oracle(check, target)) continue;
    }
    inter[j] = g ^ pad;
    return (inter[j] as number) ^ prev[j];
  }
  throw new Error('No padding byte found: the oracle may be inconsistent');
}

/** Step through the attack byte by byte: each call to `next` recovers one more byte. */
export function paddingOracleAttack(oracle: Oracle, iv: Uint8Array, ct: Uint8Array) {
  const blocks = ct.length / 16;
  const plain: (number | null)[] = new Array(ct.length).fill(null);
  let block = blocks - 1;
  let j = 15;
  let inter: (number | null)[] = new Array(16).fill(null);
  return {
    state: (): OracleState => ({ plain: [...plain], block, byte: j, done: block < 0 }),
    next(): OracleState {
      if (block < 0) return this.state();
      const prev = block === 0 ? iv : ct.subarray((block - 1) * 16, block * 16);
      const target = ct.subarray(block * 16, (block + 1) * 16);
      plain[block * 16 + j] = recoverByte(oracle, prev, target, inter, j);
      j--;
      if (j < 0) {
        block--;
        j = 15;
        inter = new Array(16).fill(null);
      }
      return this.state();
    },
  };
}

/** Convenience for tests and the lab: encrypt a secret cookie under a random key. */
export function vulnerableCookie(message: Uint8Array, key: Uint8Array, iv: Uint8Array) {
  return { iv, ct: cbcEncrypt(message, key, iv) };
}
