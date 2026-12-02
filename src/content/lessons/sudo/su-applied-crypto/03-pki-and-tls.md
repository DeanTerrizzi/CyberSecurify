---
id: pki-and-tls
title: PKI and TLS in Depth
summary: The TLS 1.3 handshake, how certificate chains are validated, hostname matching, revocation, the move to 47-day certificates, and what happens when a CA loses trust.
minutes: 21
xp: 130
tags: tls, pki, certificates, x.509, https
---

TLS protects almost everything that crosses a network, and public key infrastructure (PKI) is how a client knows it's talking to the real server and not an impostor. Security engineers deal with both constantly: outages from expired certificates, interception in corporate proxies, mutual TLS between services, and incident questions like "could the attacker have read that traffic?"

## The TLS 1.3 handshake

TLS 1.3 (2018) simplified and hardened the protocol:

1. **ClientHello**: supported cipher suites and a key share (an ephemeral Diffie-Hellman public key, increasingly a hybrid with post-quantum ML-KEM).
2. **ServerHello**: the server's key share. Both sides now derive the handshake keys, and everything after this point is encrypted.
3. The server sends its **Certificate** and a **CertificateVerify** signature proving it holds the private key, then **Finished**.
4. The client checks it all and sends its own **Finished**. Application data flows after a single round trip.

Every connection uses fresh ephemeral keys, giving **forward secrecy**: stealing the server's private key later doesn't decrypt recorded traffic. TLS 1.3 also removed the legacy options behind years of attacks: RSA key exchange, CBC-mode ciphers, RC4, SHA-1, compression and renegotiation.

:::widget tls-handshake
:::

## Validating a certificate chain

The server sends its **leaf certificate** plus **intermediate CA** certificates. The client must check:

- each signature in the chain, up to a **root** in its trust store;
- every certificate is within its **validity dates**;
- the hostname matches a **Subject Alternative Name** in the leaf;
- the issuing certificates are actually CAs (basic constraints) and are allowed to sign certificates (key usage);
- revocation status and certificate transparency proof (browsers require certificates to be publicly logged).

:::widget cert-chain
:::

## Lifetimes, revocation and automation

Revocation has always been unreliable: online checks are slow and fail open, so browsers increasingly rely on their own compressed revocation lists and on **short lifetimes**. In April 2025 the CA/Browser Forum voted (ballot SC-081) to cut the maximum public TLS certificate lifetime from 398 days to **200 days from 15 March 2026**, **100 days from 2027** and **47 days from March 2029**. Renewing by hand will no longer work: automate issuance and renewal with the **ACME** protocol (as Let's Encrypt does), and monitor expiry anyway.

## When a CA loses trust

Every root in the trust store can issue a certificate for any domain, so CAs are held to strict rules. **DigiNotar** was hacked in 2011, issued fraudulent certificates (including for Google), and was removed from trust stores within weeks, then went bankrupt. In 2024, Google Chrome stopped trusting new certificates from **Entrust** after a long series of compliance failures. Certificate transparency logs make misissuance visible: monitor them for your own domains.

:::exercise
id: cert-hostname
title: Validate a certificate for a hostname
--- prompt
Write `host_matches(pattern, host)` and `valid_for(cert, host, today)`.

- Matching is case-insensitive and ignores a trailing dot. A wildcard is allowed **only as the entire left-most label** (`*.example.com`) and matches **exactly one** label: `a.example.com`, but not `example.com` or `a.b.example.com`. Any other use of `*` never matches.
- `cert` has `san` (a list of patterns), `not_before` and `not_after` (ISO dates). `valid_for` returns `True` if `today` is within the dates (inclusive) and a SAN matches.
--- starter
def host_matches(pattern: str, host: str) -> bool:
    pass

def valid_for(cert: dict, host: str, today: str) -> bool:
    pass
--- solution
def host_matches(pattern: str, host: str) -> bool:
    p = pattern.lower().rstrip(".")
    h = host.lower().rstrip(".")
    p_labels, h_labels = p.split("."), h.split(".")
    if "*" not in p:
        return p == h
    if p_labels[0] != "*" or any("*" in l for l in p_labels[1:]):
        return False
    return len(p_labels) == len(h_labels) and h_labels[0] != "" and p_labels[1:] == h_labels[1:]

def valid_for(cert: dict, host: str, today: str) -> bool:
    if not (cert["not_before"] <= today <= cert["not_after"]):
        return False
    return any(host_matches(p, host) for p in cert["san"])
--- tests
assert host_matches("*.larkspur.example", "vpn.larkspur.example")
assert host_matches("*.Larkspur.example", "VPN.larkspur.example."), "Case and trailing dot don't matter"
assert not host_matches("*.larkspur.example", "larkspur.example"), "A wildcard needs a label"
assert not host_matches("*.larkspur.example", "a.vpn.larkspur.example"), "Only one label"
assert not host_matches("v*.larkspur.example", "vpn.larkspur.example"), "Partial wildcards are rejected"
assert not host_matches("vpn.*.example", "vpn.larkspur.example"), "Wildcards only in the left-most label"
assert host_matches("larkspur.example", "larkspur.example")
cert = {"san": ["larkspur.example", "*.larkspur.example"], "not_before": "2026-09-01", "not_after": "2027-03-19"}
assert valid_for(cert, "www.larkspur.example", "2026-12-01")
assert not valid_for(cert, "www.larkspur.example", "2027-03-20"), "Expired"
assert not valid_for(cert, "larkspur.example.attacker.test", "2026-12-01"), "Wrong host"
--- hint
Split pattern and host into labels. Without a `*`, compare exactly. With one, the first label must be exactly `*`, no other label may contain `*`, the label counts must match, and everything after the first label must be equal.
:::

:::quiz
Q: What gives TLS 1.3 forward secrecy?
+ Fresh ephemeral key exchange for every connection
- Longer certificates
- RSA key exchange
- Certificate transparency
E: Without the ephemeral keys, a later key theft can't decrypt recorded sessions.

Q: Does a certificate for *.larkspur.example cover larkspur.example itself?
+ No: the wildcard must match exactly one label
- Yes, always
- Only in Chrome
- Only for HTTP
E: Certificates usually list both the bare domain and the wildcard as separate SANs.

Q: Why is the industry moving to much shorter certificate lifetimes?
+ Revocation is unreliable, so short lifetimes limit how long a compromised or misissued certificate stays useful, and they force automation
- Certificates are expensive to store
- Longer certificates are slower
- Browsers can't read long certificates
E: From March 2029 the maximum will be 47 days.
:::
