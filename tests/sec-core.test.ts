import { describe, expect, it } from 'vitest';
import { bitDistance, hmacSha256, md5Hex, sha256, sha256Hex, toHex } from '@/lib/sec/hash';
import { cbcDecryptRaw, cbcEncrypt, ctrXor, ecbEncrypt, encryptBlock, decryptBlock, expandKey, pkcs7Pad, pkcs7Unpad } from '@/lib/sec/aes';
import { entropy, fromBase64, fromHex, hexdump, rot13, runRecipe, toBase64, urlDecode, urlEncode, utf8Bytes, utf8Text, xorBytes } from '@/lib/sec/encoding';
import { caesar, crackCaesar, crackVigenere, guessKeyLength, indexOfCoincidence, vigenere } from '@/lib/sec/classical';
import { bigIntToBytes, bytesToBigInt, egcd, gcd, iroot, isProbablePrime, modInverse, modPow, nextPrime, rsaKey } from '@/lib/sec/numbers';
import { buildPacket, checksumValid, cidrInfo, classify, formatIPv4, inSubnet, internetChecksum, parseIPv4 } from '@/lib/sec/net';

const hex = (s: string) => fromHex(s);

describe('hashes', () => {
  it('SHA-256 matches FIPS 180-4 vectors', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    expect(sha256Hex('a'.repeat(1000))).toBe('41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3');
  });

  it('HMAC-SHA256 matches RFC 4231 test case 2', () => {
    expect(toHex(hmacSha256('Jefe', 'what do ya want for nothing?'))).toBe('5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
  });

  it('MD5 matches RFC 1321 vectors', () => {
    expect(md5Hex('')).toBe('d41d8cd98f00b204e9800998ecf8427e');
    expect(md5Hex('abc')).toBe('900150983cd24fb0d6963f7d28e17f72');
    expect(md5Hex('message digest')).toBe('f96b697d7cb7938d525a2f31aaf161d0');
    expect(md5Hex('12345678901234567890123456789012345678901234567890123456789012345678901234567890')).toBe('57edf4a22be3c955ac49da2e2107b67a');
  });

  it('shows the avalanche effect: one flipped input bit changes about half the output bits', () => {
    const a = sha256('transfer $100');
    const b = sha256('transfer $900');
    const d = bitDistance(a, b);
    expect(d).toBeGreaterThan(90);
    expect(d).toBeLessThan(170);
  });
});

describe('AES-128', () => {
  it('matches the FIPS 197 example', () => {
    const rk = expandKey(hex('000102030405060708090a0b0c0d0e0f'));
    const ct = encryptBlock(hex('00112233445566778899aabbccddeeff'), rk);
    expect(toHex(ct)).toBe('69c4e0d86a7b0430d8cdb78070b4c55a');
    expect(toHex(decryptBlock(ct, rk))).toBe('00112233445566778899aabbccddeeff');
  });

  it('matches the NIST SP 800-38A ECB and CBC vectors', () => {
    const key = hex('2b7e151628aed2a6abf7158809cf4f3c');
    const pt = hex('6bc1bee22e409f96e93d7e117393172a');
    expect(toHex(ecbEncrypt(pt, key, false))).toBe('3ad77bb40d7a3660a89ecaf32466ef97');
    expect(toHex(cbcEncrypt(pt, key, hex('000102030405060708090a0b0c0d0e0f'), false))).toBe('7649abac8119b246cee98e9b12e9197d');
  });

  it('ECB leaks equal blocks; CBC hides them', () => {
    const key = hex('2b7e151628aed2a6abf7158809cf4f3c');
    const data = new Uint8Array(64).fill(65);
    const ecb = ecbEncrypt(data, key, false);
    expect(toHex(ecb.subarray(0, 16))).toBe(toHex(ecb.subarray(16, 32)));
    const cbc = cbcEncrypt(data, key, new Uint8Array(16), false);
    expect(toHex(cbc.subarray(0, 16))).not.toBe(toHex(cbc.subarray(16, 32)));
  });

  it('round-trips CBC with PKCS#7 and rejects bad padding', () => {
    const key = hex('000102030405060708090a0b0c0d0e0f');
    const iv = hex('0f0e0d0c0b0a09080706050403020100');
    const msg = utf8Bytes('Attack at dawn, bring snacks.');
    const ct = cbcEncrypt(msg, key, iv);
    expect(utf8Text(pkcs7Unpad(cbcDecryptRaw(ct, key, iv))!)).toBe('Attack at dawn, bring snacks.');
    expect(pkcs7Pad(new Uint8Array(16)).length).toBe(32);
    expect(pkcs7Unpad(Uint8Array.from([...new Array(15).fill(1), 3]))).toBeNull();
  });

  it('CTR mode decrypts with the same operation', () => {
    const key = hex('000102030405060708090a0b0c0d0e0f');
    const nonce = new Uint8Array(12).fill(7);
    const msg = utf8Bytes('stream ciphers XOR a keystream');
    expect(utf8Text(ctrXor(ctrXor(msg, key, nonce), key, nonce))).toBe('stream ciphers XOR a keystream');
  });
});

describe('encodings', () => {
  it('Base64 round-trips and matches RFC 4648', () => {
    expect(toBase64(utf8Bytes('foobar'))).toBe('Zm9vYmFy');
    expect(toBase64(utf8Bytes('fo'))).toBe('Zm8=');
    expect(utf8Text(fromBase64('Zm9vYg=='))).toBe('foob');
    expect(toBase64(Uint8Array.from([0xfb, 0xff]), true)).toBe('-_8');
    expect(() => fromBase64('not*base64')).toThrow();
  });

  it('handles hex, URL encoding, ROT13 and XOR', () => {
    expect(utf8Text(fromHex('48 65 6c 6c 6f'))).toBe('Hello');
    expect(urlEncode("a b&c=d'")).toBe('a%20b%26c%3Dd%27');
    expect(urlDecode('%3Cscript%3E+x')).toBe('<script> x');
    expect(rot13('Hello, World!')).toBe('Uryyb, Jbeyq!');
    const k = utf8Bytes('key');
    expect(utf8Text(xorBytes(xorBytes(utf8Bytes('secret'), k), k))).toBe('secret');
  });

  it('chains a recipe like CyberChef', () => {
    const r = runRecipe('SGVsbG8gd29ybGQ=', [{ op: 'from-base64' }, { op: 'to-hex' }]);
    expect(r.ok && utf8Text(r.bytes)).toBe('48656c6c6f20776f726c64');
    const bad = runRecipe('%%%', [{ op: 'from-base64' }]);
    expect(bad.ok).toBe(false);
  });

  it('measures entropy and renders a hexdump', () => {
    expect(entropy(new Uint8Array(100))).toBe(0);
    expect(entropy(Uint8Array.from({ length: 256 }, (_, i) => i))).toBeCloseTo(8, 6);
    expect(hexdump(utf8Bytes('ABC'))[0]).toBe('00000000  41 42 43' + ' '.repeat(39) + '  |ABC|');
  });
});

const ENGLISH =
  'It was a bright cold day in April and the clocks were striking thirteen. Security is a process, not a product, and every defender learns that attackers only need to be right once while defenders must be right every time. Patch your systems, watch your logs and question every assumption you make about who is allowed to do what.';

describe('classical ciphers', () => {
  it('cracks Caesar by frequency analysis', () => {
    const ct = caesar(ENGLISH, 11);
    const r = crackCaesar(ct);
    expect(r.shift).toBe(11);
    expect(r.plaintext).toBe(ENGLISH);
  });

  it('finds the Vigenère key length and key', () => {
    const ct = vigenere(ENGLISH, 'SHELL');
    expect(indexOfCoincidence(ENGLISH)).toBeGreaterThan(0.06);
    expect(indexOfCoincidence(ct)).toBeLessThan(0.055);
    expect(guessKeyLength(ct).length).toBe(5);
    expect(crackVigenere(ct).key).toBe('SHELL');
    expect(vigenere(ct, 'SHELL', true)).toBe(ENGLISH);
  });
});

describe('number theory', () => {
  it('does modular arithmetic', () => {
    expect(modPow(4n, 13n, 497n)).toBe(445n);
    expect(gcd(462n, 1071n)).toBe(21n);
    const [g, x, y] = egcd(240n, 46n);
    expect(g).toBe(2n);
    expect(240n * x + 46n * y).toBe(2n);
    expect(modInverse(3n, 11n)).toBe(4n);
    expect(modInverse(6n, 9n)).toBeNull();
  });

  it('tests primality and finds roots', () => {
    expect(isProbablePrime(2n ** 61n - 1n)).toBe(true);
    expect(isProbablePrime(561n)).toBe(false); // a Carmichael number
    expect(nextPrime(100n)).toBe(101n);
    expect(iroot(27000000n, 3)).toEqual({ root: 300n, exact: true });
    expect(iroot(10n ** 40n + 1n, 2).exact).toBe(false);
  });

  it('builds textbook RSA that round-trips', () => {
    const k = rsaKey(61n, 53n, 17n)!;
    expect(k.n).toBe(3233n);
    expect(k.d).toBe(2753n); // the classic textbook example (413 would be the inverse mod λ(n) = 780)
    const m = 65n;
    expect(modPow(modPow(m, k.e, k.n), k.d, k.n)).toBe(m);
    expect(bytesToBigInt(bigIntToBytes(123456789n))).toBe(123456789n);
  });
});

describe('networking', () => {
  it('does CIDR maths', () => {
    const ip = parseIPv4('192.168.10.77')!;
    const c = cidrInfo(ip, 26);
    expect(formatIPv4(c.network)).toBe('192.168.10.64');
    expect(formatIPv4(c.broadcast)).toBe('192.168.10.127');
    expect(formatIPv4(c.mask)).toBe('255.255.255.192');
    expect(c.usable).toBe(62);
    expect(inSubnet(parseIPv4('172.20.1.1')!, parseIPv4('172.16.0.0')!, 12)).toBe(true);
    expect(inSubnet(parseIPv4('172.32.1.1')!, parseIPv4('172.16.0.0')!, 12)).toBe(false);
    expect(cidrInfo(ip, 31).usable).toBe(2);
    expect(parseIPv4('256.1.1.1')).toBeNull();
    expect(classify(parseIPv4('169.254.3.4')!)).toMatch(/Link-local/);
    expect(classify(parseIPv4('8.8.8.8')!)).toBe('Public');
  });

  it('computes the RFC 1071 checksum example', () => {
    // The worked example from RFC 1071: 0001 f203 f4f5 f6f7 sums to ddf2, checksum 220d.
    expect(internetChecksum(hex('0001f203f4f5f6f7'))).toBe(0x220d);
  });

  it('builds packets whose checksums verify', () => {
    for (const proto of ['tcp', 'udp', 'icmp'] as const) {
      const { bytes, fields } = buildPacket({ srcIp: '10.0.0.2', dstIp: '10.0.0.3', ttl: 64, proto, srcPort: 40000, dstPort: 22, flags: ['SYN'], seq: 1000, payload: 'hi' });
      expect(checksumValid(bytes.subarray(14, 34))).toBe(true);
      const total = fields.filter((f) => f.layer !== 'Ethernet').reduce((n, f) => Math.max(n, f.offset + f.length), 0);
      expect(total).toBe(bytes.length);
      if (proto === 'icmp') expect(checksumValid(bytes.subarray(34))).toBe(true);
    }
  });
});
