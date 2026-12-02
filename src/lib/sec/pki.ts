/** A simplified model of how a browser validates a TLS certificate chain (for the certificate-chain lab). */

export interface Cert {
  subject: string;
  issuer: string;
  /** Names the certificate is valid for (leaf only). */
  san?: string[];
  notBefore: string;
  notAfter: string;
  isCA: boolean;
  revoked?: boolean;
  /** Whether the issuer's signature on this certificate verifies. */
  signatureValid: boolean;
}

export interface ChainResult {
  ok: boolean;
  steps: { cert: string; ok: boolean; reason: string }[];
  error?: string;
}

const inDate = (c: Cert, today: string) => c.notBefore <= today && today <= c.notAfter;

/** Does a SAN entry match the hostname? Supports a single left-most wildcard label (*.example.com). */
export function hostMatches(pattern: string, host: string): boolean {
  const p = pattern.toLowerCase();
  const h = host.toLowerCase();
  if (p === h) return true;
  if (p.startsWith('*.')) {
    const rest = p.slice(2);
    const dot = h.indexOf('.');
    return dot > 0 && h.slice(dot + 1) === rest;
  }
  return false;
}

/**
 * Validate leaf → intermediates → a root in the trust store. The chain is the server's leaf followed by
 * whatever intermediates it sent.
 */
export function validateChain(chain: Cert[], trustStore: Cert[], host: string, today: string): ChainResult {
  const steps: ChainResult['steps'] = [];
  const fail = (error: string): ChainResult => ({ ok: false, steps, error });
  const leaf = chain[0];
  if (!leaf) return fail('The server sent no certificate.');
  if (!(leaf.san ?? []).some((s) => hostMatches(s, host))) {
    steps.push({ cert: leaf.subject, ok: false, reason: `None of its names (${(leaf.san ?? []).join(', ')}) match ${host}.` });
    return fail('Hostname mismatch: the certificate is for a different site.');
  }
  let cur = leaf;
  const pool = chain.slice(1);
  for (let depth = 0; depth < 6; depth++) {
    if (!inDate(cur, today)) {
      steps.push({ cert: cur.subject, ok: false, reason: `Valid ${cur.notBefore} to ${cur.notAfter}; today is ${today}.` });
      return fail(`${cur.subject} has expired or is not yet valid.`);
    }
    if (cur.revoked) {
      steps.push({ cert: cur.subject, ok: false, reason: 'Listed as revoked by its issuer.' });
      return fail(`${cur.subject} has been revoked.`);
    }
    const anchor = trustStore.find((t) => t.subject === cur.issuer);
    const issuer = anchor ?? pool.find((c) => c.subject === cur.issuer);
    if (!issuer) {
      steps.push({ cert: cur.subject, ok: false, reason: `Issued by "${cur.issuer}", which is neither trusted nor in the chain the server sent.` });
      return fail(cur.subject === cur.issuer ? 'Self-signed certificate that the device does not trust.' : 'Incomplete chain or unknown issuer.');
    }
    if (!issuer.isCA) {
      steps.push({ cert: cur.subject, ok: false, reason: `"${issuer.subject}" is not allowed to issue certificates.` });
      return fail('The issuer is not a certificate authority.');
    }
    if (!cur.signatureValid) {
      steps.push({ cert: cur.subject, ok: false, reason: `The signature from "${issuer.subject}" does not verify: the certificate was altered or forged.` });
      return fail('Bad signature.');
    }
    steps.push({ cert: cur.subject, ok: true, reason: anchor ? `Signed by "${issuer.subject}", a root in the trust store.` : `Signed by "${issuer.subject}".` });
    if (anchor) {
      if (!inDate(anchor, today)) return fail(`The root "${anchor.subject}" has expired.`);
      steps.push({ cert: anchor.subject, ok: true, reason: 'Trusted root (shipped with the operating system or browser).' });
      return { ok: true, steps };
    }
    cur = issuer;
  }
  return fail('Chain too long.');
}
