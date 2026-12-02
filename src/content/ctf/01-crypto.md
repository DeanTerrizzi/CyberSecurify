---
category: crypto
---

:::problem
id: ctf-crypto-base64
title: Encrypted, they said
difficulty: 1
tags: encoding, base64
flag: CY{b4s3_64_1s_n0t_encrypt10n}
--- prompt
An intern "encrypted" the vault code before pasting it into a public chat channel:

```
Q1l7YjRzM182NF8xc19uMHRfZW5jcnlwdDEwbn0=
```

Recover the flag.
--- hint
Look at the alphabet: upper and lower case letters, digits, and `=` padding at the end.
--- hint
Try the From Base64 step in the Encoding Workbench lab.
--- solution
It's Base64, an **encoding**, not encryption: anyone can reverse it, no key needed. Decoding gives the flag.
:::

:::problem
id: ctf-crypto-caesar
title: Imperial secrets
difficulty: 1
tags: classical, caesar
flag: CY{r0t4te_and_rep3at}
--- prompt
A note found taped under a desk reads:

```
LH{a0c4cn_jwm_any3jc}
```

The letters look shifted. Recover the flag.
--- hint
Every flag starts with `CY{`. How far is `L` from `C` in the alphabet?
--- hint
Only letters are shifted; digits, braces and underscores stay put.
--- solution
`L` is 9 letters after `C`, so every letter was shifted forward by 9. Shifting each letter back by 9 (and leaving other characters alone) gives the flag. With only 25 possible keys, a Caesar cipher falls to brute force instantly.
:::

:::problem
id: ctf-crypto-xor1
title: One byte of secrecy
difficulty: 2
tags: xor, known plaintext
flag: CY{s1ngle_byte_x0r_l34ks}
--- prompt
Malware hides its configuration flag by XORing every byte with the same secret byte. Here's the hex:

```
1f05272f6d323b3039033e25283903246c2e03306f68372f21
```
--- hint
You know the plaintext starts with `CY{`. What is `0x1f XOR ord('C')`?
--- hint
XOR the whole message with the key you found.
--- solution
XORing the first ciphertext byte (`0x1f`) with `C` (`0x43`) reveals the key `0x5c`. XORing every byte with it decrypts the flag. Known plaintext breaks single-byte XOR immediately.
:::

:::problem
id: ctf-crypto-vigenere
title: The bird's key
difficulty: 2
tags: classical, vigenere
flag: CY{v1gen3re_n33ds_l0ng_k3ys}
--- prompt
An insider at Larkspur Labs left this message for an accomplice:

```
Xevd xe rd ehv vzausyg uynk rpeei dse reoik. Pwax: MJ{v1xoy3rv_x33os_c0xr_k3pc}
```

It's a Vigenère cipher. Investigators believe the key is a four-letter English word connected to the company's name.
--- hint
Larkspur is a flower, but its name begins with a bird.
--- hint
The key advances only on letters; spaces, digits and punctuation are left as they are.
--- solution
The key is **LARK**. Subtracting the repeating key letter by letter (skipping non-letters) recovers the message and the flag. Short, guessable keys make Vigenère trivial; frequency analysis breaks it even without a guess.
:::

:::problem
id: ctf-crypto-md5
title: Unsalted and unlucky
difficulty: 2
tags: hashing, password cracking
flag: CY{honeypot}
--- prompt
A leaked database stores the admin's password as an **unsalted MD5** hash:

```
c3b806aa71f0887773210e75dd12bdad
```

A wordlist from a previous breach:

```
sunshine, larkspur2026, shellby, turtlepower, password1, letmein, dragon, monkey, qwerty123, welcome1, vaultkeeper, firewall, springtime, baseball, summer2026, iloveyou, trustno1, admin123, hunter2, correcthorse, batterystaple, lighthouse, starfish, nightowl, blueteam, redteam, purpleteam, kerberos, honeypot, sandbox
```

The flag is the password wrapped in the flag format: `CY{password}`.
--- hint
Hash every word with MD5 and compare. Python: `hashlib.md5(word.encode()).hexdigest()`.
--- solution
Hashing each candidate finds that `honeypot` matches. Unsalted fast hashes fall to wordlists and precomputed tables; real systems should use Argon2id, scrypt or bcrypt with unique salts.
:::

:::problem
id: ctf-crypto-keystream
title: Two messages, one keystream
difficulty: 3
tags: stream ciphers, nonce reuse
flag: CY{n3v3r_r3us3_a_k3ystr34m}
--- prompt
A custom chat app encrypts every message by XORing it with the **same** keystream. You captured two ciphertexts (hex):

```
c1 = 01311832301a6367550ae05ea77903ab669eacfbdd1b8ad034a8ed32ad70b8cb7be892586f96f5857c083df8baba1128f28c6316d31b4ac005c546c2d07c9014e68615
c2 = 1f163e124235525b0728d372847952f430cda189b64dd4d278bbed02ab22b9dd68c39b6224f3dcb828196bbea3ae5769f582371dcf4f08d60bcb46c2d9
```

You also know the first message is a standard memo header:

```
INTERNAL MEMO 2026-12-01: rotate the VPN certificates before Friday
```

Recover the flag from the second message.
--- hint
If c1 = p1 ⊕ k and c2 = p2 ⊕ k, what is c1 ⊕ c2?
--- hint
p2 = c1 ⊕ c2 ⊕ p1, byte by byte.
--- solution
With a reused keystream, the keystream cancels out: $c_1 \oplus c_2 = p_1 \oplus p_2$. XORing in the known $p_1$ leaves $p_2$, which contains the flag. Never reuse a key and nonce pair with a stream cipher, CTR or GCM.
:::

:::problem
id: ctf-crypto-rsa-cube
title: Textbook RSA, small exponent
difficulty: 3
tags: rsa, small exponent
flag: CY{cub3_r00ts_br34k_t3xtb00k}
--- prompt
A developer encrypted the flag with **textbook RSA** (no padding) and `e = 3`:

```
n = 75206832341152616961122971171086163409583071092041712188674997445155314927293245744631160334115627432797364715985144953541394814812685390073751129530399057074192389351675365886276485300467720497140706161651782009640455536006976681246999236637013206901863032295948716188282400141698570345100193123701095760651
e = 3
c = 5986334336264500356145665277007748578544776262198863495674101033664506027560586089996570045746276270350625139733442750203511417792652727653361016772633532714743632446179509092301499993939728053598996412044901
```
--- hint
The message is short. Is $m^3$ even bigger than $n$?
--- hint
If $m^3 < n$, then $c = m^3$ over the ordinary integers. Take an exact integer cube root (not floating point).
--- solution
The flag is about 230 bits, so $m^3$ is about 690 bits: smaller than the 1024-bit modulus. No modular reduction happened, so $c = m^3$ exactly and an integer cube root returns $m$. Convert it to bytes for the flag. Proper padding (OAEP) makes every encrypted message large and randomised.
:::

:::problem
id: ctf-crypto-shared-prime
title: Bad randomness at boot
difficulty: 4
tags: rsa, factoring, gcd
flag: CY{gcd_f4ct0rs_sh4r3d_pr1m3s}
--- prompt
Two IoT devices from the same production line generated their RSA keys at first boot, with poor randomness. You have both public keys and a message encrypted to the first device:

```
n1 = 119209550052749763319522811684788812937115087234031275265235215947637209218296564656961599105232390175663117871028378879795202633589784000879520870130120193928678486370025817921700492739244004073325332531860460817782975939246047432079075150393315163360850589649187932313854919247792379435640570739240510694331
n2 = 88982673894347118102626714668786473831825198038297952620993996071995745733642603561922882939359657641765192303124154179909918436989928113420771691617973754497826768714700652516391754069173685464503853517482728299284028464803307083772687085191628283718058115059188638610864052206990320793352196178483596997891
e  = 65537
c  = 90538680066139118629759500022248586143458819461121520350440281963605886827103006109304294015920948773393355940723785131441211455285210958540144093713204491282153384463504077562866475709833406354091745089511557065360264663763759581296668285435210436684959345271346779138462252290050608865024105812448087693601
```
--- hint
If two moduli share a prime factor, what does $\gcd(n_1, n_2)$ give you?
--- hint
With $p$ and $q = n_1 / p$, compute $d = e^{-1} \bmod (p-1)(q-1)$ and decrypt.
--- solution
$\gcd(n_1, n_2)$ is the shared prime $p$. Then $q = n_1 / p$, $d = e^{-1} \bmod (p-1)(q-1)$ and $m = c^d \bmod n_1$, which decodes to the flag. In 2012, researchers factored real-world keys this way by computing gcds across millions of public keys.
:::
