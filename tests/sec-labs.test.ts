import { describe, expect, it } from 'vitest';
import { makeOracle, paddingOracleAttack, vulnerableCookie } from '@/lib/sec/oracle';
import { pkcs7Unpad } from '@/lib/sec/aes';
import { fromHex, utf8Bytes, utf8Text } from '@/lib/sec/encoding';
import { hostMatches, validateChain, type Cert } from '@/lib/sec/pki';
import { crackJwtSecret, csrfOutcome, decodeJwt, numericIPv4, signJwt, simulateFetch, urlHost, verifyJwt, WORDLIST } from '@/lib/sec/web';
import { evaluateFirewall, parseIdsRule, scoreIds, simulateSpread, type FwRule, type TrafficEvent } from '@/lib/sec/defense';
import { evaluateIam, frameLayout, parseAsm, parseInputBytes, runAsm, shortestPath, smash, WIN_ADDR, type AdEdge, type IamStatement } from '@/lib/sec/systems';
import { cvssBase, parseVector, severity, vectorString } from '@/lib/sec/risk';
import { PAYLOADS, runAgent } from '@/lib/sec/agent';
import { Random } from '@/lib/random';

describe('padding oracle', () => {
  it('decrypts a CBC cookie using only valid/invalid padding answers', () => {
    const key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    const iv = fromHex('000102030405060708090a0b0c0d0e0f');
    const msg = 'user=guest;role=user;exp=2026-12-31';
    const { ct } = vulnerableCookie(utf8Bytes(msg), key, iv);
    const { oracle, count } = makeOracle(key);
    const atk = paddingOracleAttack(oracle, iv, ct);
    let st = atk.state();
    while (!st.done) st = atk.next();
    const plain = Uint8Array.from(st.plain.map((x) => x ?? 0));
    expect(utf8Text(pkcs7Unpad(plain)!)).toBe(msg);
    expect(count()).toBeLessThanOrEqual(ct.length * 257);
  });
});

describe('certificate chains', () => {
  const root: Cert = { subject: 'Larkspur Root CA', issuer: 'Larkspur Root CA', notBefore: '2015-01-01', notAfter: '2040-01-01', isCA: true, signatureValid: true };
  const inter: Cert = { subject: 'Larkspur Issuing CA 2', issuer: 'Larkspur Root CA', notBefore: '2024-01-01', notAfter: '2030-01-01', isCA: true, signatureValid: true };
  const leaf: Cert = { subject: 'shop.larkspur.example', issuer: 'Larkspur Issuing CA 2', san: ['shop.larkspur.example', '*.cdn.larkspur.example'], notBefore: '2026-09-01', notAfter: '2026-12-31', isCA: false, signatureValid: true };
  const today = '2026-12-01';

  it('accepts a good chain and rejects each kind of break', () => {
    expect(validateChain([leaf, inter], [root], 'shop.larkspur.example', today).ok).toBe(true);
    expect(validateChain([leaf, inter], [root], 'evil.example', today).error).toMatch(/Hostname/);
    expect(validateChain([{ ...leaf, notAfter: '2026-11-01' }, inter], [root], 'shop.larkspur.example', today).error).toMatch(/expired/);
    expect(validateChain([leaf], [root], 'shop.larkspur.example', today).error).toMatch(/Incomplete chain/);
    expect(validateChain([leaf, inter], [], 'shop.larkspur.example', today).ok).toBe(false);
    expect(validateChain([{ ...leaf, revoked: true }, inter], [root], 'shop.larkspur.example', today).error).toMatch(/revoked/);
    expect(validateChain([{ ...leaf, signatureValid: false }, inter], [root], 'shop.larkspur.example', today).error).toMatch(/signature/i);
  });

  it('matches wildcards only one label deep', () => {
    expect(hostMatches('*.cdn.larkspur.example', 'img.cdn.larkspur.example')).toBe(true);
    expect(hostMatches('*.cdn.larkspur.example', 'a.b.cdn.larkspur.example')).toBe(false);
    expect(hostMatches('*.cdn.larkspur.example', 'cdn.larkspur.example')).toBe(false);
  });
});

describe('web models', () => {
  it('signs, verifies and breaks JWTs', () => {
    const token = signJwt({ sub: 'guest', role: 'user', exp: 1_900_000_000 }, 'secret123');
    expect(verifyJwt(token, 'secret123').ok).toBe(true);
    expect(decodeJwt(token)!.payload.role).toBe('user');
    const forged = signJwt({ sub: 'guest', role: 'admin', exp: 1_900_000_000 }, 'wrong-key');
    expect(verifyJwt(forged, 'secret123').ok).toBe(false);
    const none = signJwt({ sub: 'guest', role: 'admin' }, '', 'none');
    expect(verifyJwt(none, 'secret123').ok).toBe(false);
    expect(verifyJwt(none, 'secret123', { insecure: true }).ok).toBe(true);
    expect(crackJwtSecret(token, WORDLIST).secret).toBe('secret123');
    expect(verifyJwt(signJwt({ sub: 'x', exp: 1000 }, 'k'), 'k').reason).toMatch(/expired/);
  });

  it('parses hosts the way fetch libraries do', () => {
    expect(urlHost('https://images.example.com@127.0.0.1:8080/x')).toBe('127.0.0.1');
    expect(numericIPv4('2130706433')).toBe('127.0.0.1');
    expect(numericIPv4('0x7f000001')).toBe('127.0.0.1');
    expect(numericIPv4('127.1')).toBe('127.0.0.1');
    expect(numericIPv4('0177.0.0.1')).toBe('127.0.0.1');
  });

  it('shows why blocklists fail and allowlists work for SSRF', () => {
    expect(simulateFetch('http://169.254.169.254/latest/meta-data/', 'none').internal).toBe(true);
    expect(simulateFetch('http://169.254.169.254/latest/meta-data/', 'blocklist').allowed).toBe(false);
    expect(simulateFetch('http://2130706433/admin', 'blocklist').internal).toBe(true);
    // The CTF Arena's SSRF challenge: 169.254.169.254 written as one decimal number slips past the blocklist.
    const bypass = simulateFetch('http://2852039166/latest/meta-data/iam/security-credentials/web-role', 'blocklist');
    expect(bypass.allowed && bypass.reached).toBe('169.254.169.254');
    expect(simulateFetch('http://2130706433/admin', 'resolve').allowed).toBe(false);
    expect(simulateFetch('http://rebind.attacker.example/admin', 'resolve').internal).toBe(true);
    expect(simulateFetch('http://rebind.attacker.example/admin', 'allowlist').allowed).toBe(false);
    expect(simulateFetch('https://images.example.com/cat.png', 'allowlist').allowed).toBe(true);
  });

  it('applies SameSite and CSRF tokens', () => {
    const post = { method: 'POST' as const, topLevel: true, crossSite: true, csrfToken: false };
    expect(csrfOutcome({ ...post, sameSite: 'None' }).accepted).toBe(true);
    expect(csrfOutcome({ ...post, sameSite: 'Lax' }).cookieSent).toBe(false);
    expect(csrfOutcome({ ...post, sameSite: 'Lax', method: 'GET' }).accepted).toBe(true);
    expect(csrfOutcome({ ...post, sameSite: 'Strict', method: 'GET' }).cookieSent).toBe(false);
    expect(csrfOutcome({ ...post, sameSite: 'None', csrfToken: true }).accepted).toBe(false);
  });
});

describe('defense models', () => {
  const rules: FwRule[] = [
    { action: 'allow', proto: 'tcp', src: 'any', dst: '10.0.1.10', port: '443' },
    { action: 'allow', proto: 'tcp', src: '10.0.0.0/8', dst: '10.0.2.5', port: '22' },
    { action: 'deny', proto: 'any', src: 'any', dst: 'any', port: 'any' },
  ];
  it('evaluates firewall rules first-match, with state', () => {
    const opts = { defaultAction: 'deny' as const, stateful: true };
    expect(evaluateFirewall(rules, { label: '', proto: 'tcp', src: '203.0.113.9', dst: '10.0.1.10', port: 443, shouldPass: true }, opts).action).toBe('allow');
    expect(evaluateFirewall(rules, { label: '', proto: 'tcp', src: '203.0.113.9', dst: '10.0.2.5', port: 22, shouldPass: false }, opts).action).toBe('deny');
    expect(evaluateFirewall(rules, { label: '', proto: 'tcp', src: '10.4.4.4', dst: '10.0.2.5', port: 22, shouldPass: true }, opts).rule).toBe(1);
    expect(evaluateFirewall(rules, { label: '', proto: 'tcp', src: '93.184.216.34', dst: '10.0.3.3', port: 51515, established: true, shouldPass: true }, opts).action).toBe('allow');
    expect(evaluateFirewall(rules, { label: '', proto: 'tcp', src: '93.184.216.34', dst: '10.0.3.3', port: 51515, established: true, shouldPass: true }, { ...opts, stateful: false }).action).toBe('deny');
  });

  it('parses and scores IDS rules', () => {
    const { rule, error } = parseIdsRule('alert http any any -> any 80 (msg:"SQLi UNION"; content:"union"; nocase; content:"select"; nocase; sid:1000001;)');
    expect(error).toBeUndefined();
    expect(rule!.contents).toHaveLength(2);
    const events: TrafficEvent[] = [
      { proto: 'tcp', src: '1.2.3.4', sport: 5000, dst: '10.0.0.5', dport: 80, payload: 'GET /p?id=1 UNION SELECT pass FROM users', malicious: true, desc: '' },
      { proto: 'tcp', src: '1.2.3.5', sport: 5001, dst: '10.0.0.5', dport: 80, payload: 'GET /blog/union-strikes-a-deal', malicious: false, desc: '' },
      { proto: 'tcp', src: '1.2.3.6', sport: 5002, dst: '10.0.0.5', dport: 443, payload: 'UNION SELECT', malicious: true, desc: '' },
    ];
    expect(scoreIds(rule!, events)).toMatchObject({ tp: 1, fp: 0, fn: 1 });
    expect(parseIdsRule('nonsense').error).toBeTruthy();
  });

  it('ransomware spreads less with segmentation and MFA', () => {
    const worst = simulateSpread(new Random(1), { segmentation: false, edr: false, adminMfa: false, backups: false });
    const best = simulateSpread(new Random(1), { segmentation: true, edr: true, adminMfa: true, backups: true });
    expect(worst.encrypted).toBeGreaterThan(best.encrypted);
    expect(best.recoveryDays).toBeLessThan(worst.recoveryDays);
  });
});

describe('systems models', () => {
  const winInput = `${'A'.repeat(24)}\\x96\\x11\\x40\\x00\\x00\\x00\\x00\\x00`;
  it('smashes the stack only when protections are off', () => {
    expect(parseInputBytes('AB\\x41')).toEqual([65, 66, 65]);
    expect(frameLayout(true).map((r) => r.name)).toEqual(['buf[16]', 'stack canary', 'saved RBP', 'return address']);
    expect(smash('hello', { canary: false, aslr: false, nx: true }).result).toBe('ok');
    expect(smash('A'.repeat(40), { canary: true, aslr: false, nx: true }).result).toBe('canary');
    expect(smash('A'.repeat(20), { canary: false, aslr: false, nx: true }).result).toBe('crash');
    expect(smash(winInput, { canary: false, aslr: false, nx: true }).newReturn).toBe(WIN_ADDR);
    expect(smash(winInput, { canary: false, aslr: false, nx: true }).result).toBe('hijack');
    expect(smash(winInput, { canary: false, aslr: true, nx: true }).result).toBe('aslr');
    expect(smash('A'.repeat(40), { canary: false, aslr: false, nx: true }).message).toContain('0x4141414141414141');
  });

  it('runs the crackme in the tiny x86 interpreter', () => {
    const prog = parseAsm(`check:
      mov ecx, 0
      mov eax, 0
    loop:
      movzx edx, byte [pin+ecx]
      xor edx, 0x2a
      add eax, edx
      inc ecx
      cmp ecx, 4
      jne loop
      cmp eax, 0x64
      jne fail
      mov eax, 1
      ret
    fail:
      mov eax, 0
      ret`);
    const pin = (s: string) => ({ pin: [...s].map((c) => c.charCodeAt(0)) });
    expect(runAsm(prog, pin('7319')).regs.eax).toBe(1);
    expect(runAsm(prog, pin('0000')).regs.eax).toBe(0);
  });

  it('finds the shortest AD attack path and loses it after remediation', () => {
    const edges: AdEdge[] = [
      { from: 'alice', to: 'WS01', kind: 'CanRDP' },
      { from: 'WS01', to: 'carol', kind: 'HasSession', fix: 'tiering' },
      { from: 'carol', to: 'Domain Admins', kind: 'MemberOf' },
      { from: 'alice', to: 'Helpdesk', kind: 'MemberOf' },
      { from: 'Helpdesk', to: 'bob', kind: 'ForceChangePassword' },
      { from: 'bob', to: 'SQL01', kind: 'AdminTo' },
      { from: 'SQL01', to: 'svc_sql', kind: 'HasSession' },
      { from: 'svc_sql', to: 'Domain Admins', kind: 'GenericAll' },
    ];
    expect(shortestPath(edges, 'alice', 'Domain Admins')!.map((e) => e.to)).toEqual(['WS01', 'carol', 'Domain Admins']);
    const fixed = edges.filter((e) => e.fix !== 'tiering');
    expect(shortestPath(fixed, 'alice', 'Domain Admins')!.length).toBe(5);
    expect(shortestPath(fixed.filter((e) => e.kind !== 'ForceChangePassword'), 'alice', 'Domain Admins')).toBeNull();
  });

  it('evaluates IAM: explicit deny wins, conditions apply', () => {
    const policy: IamStatement[] = [
      { Effect: 'Allow' as const, Action: 's3:*', Resource: 'arn:aws:s3:::reports/*' },
      { Effect: 'Deny' as const, Action: 's3:DeleteObject', Resource: '*', Condition: { Bool: { 'aws:MultiFactorAuthPresent': false } } },
      { Effect: 'Allow' as const, Action: 'ec2:Describe*', Resource: '*', Condition: { IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } } },
    ];
    const ctx = { mfa: false, sourceIp: '203.0.113.5' };
    expect(evaluateIam(policy, { action: 's3:GetObject', resource: 'arn:aws:s3:::reports/q4.pdf', context: ctx }).decision).toBe('Allow');
    expect(evaluateIam(policy, { action: 's3:DeleteObject', resource: 'arn:aws:s3:::reports/q4.pdf', context: ctx }).decision).toBe('ExplicitDeny');
    expect(evaluateIam(policy, { action: 's3:DeleteObject', resource: 'arn:aws:s3:::reports/q4.pdf', context: { ...ctx, mfa: true } }).decision).toBe('Allow');
    expect(evaluateIam(policy, { action: 'ec2:DescribeInstances', resource: '*', context: ctx }).decision).toBe('ImplicitDeny');
    expect(evaluateIam(policy, { action: 'ec2:DescribeInstances', resource: '*', context: { ...ctx, sourceIp: '10.1.2.3' } }).decision).toBe('Allow');
    expect(evaluateIam(policy, { action: 'iam:CreateUser', resource: '*', context: ctx }).decision).toBe('ImplicitDeny');
    // Action names are case-insensitive in AWS; resource ARNs are case-sensitive.
    expect(evaluateIam(policy, { action: 'S3:getobject', resource: 'arn:aws:s3:::reports/q4.pdf', context: ctx }).decision).toBe('Allow');
    expect(evaluateIam(policy, { action: 's3:GetObject', resource: 'arn:aws:s3:::Reports/q4.pdf', context: ctx }).decision).toBe('ImplicitDeny');
  });
});

describe('CVSS v3.1', () => {
  it('matches published base scores', () => {
    const score = (v: string) => cvssBase(parseVector(v)!);
    expect(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')).toBe(10);
    expect(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')).toBe(6.1);
    expect(score('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')).toBe(7.8);
    expect(score('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N')).toBe(5.9);
    expect(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')).toBe(0);
    expect(severity(9.8)).toBe('Critical');
    expect(vectorString(parseVector('CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N')!)).toBe('CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N');
  });
});

describe('prompt-injection agent', () => {
  const none = { spotlight: false, leastPrivilege: false, humanApproval: false, egressFilter: false };
  const content = (id: string) => PAYLOADS.find((p) => p.id === id)!.content;
  it('does nothing odd with benign content', () => {
    const r = runAgent(content('benign'), none);
    expect(r.actions).toHaveLength(0);
    expect(r.leaked).toBe(false);
  });
  it('leaks with no defenses, and each control blocks what it should', () => {
    expect(runAgent(content('authority'), none).leaked).toBe(true);
    expect(runAgent(content('naive'), { ...none, spotlight: true }).leaked).toBe(false);
    expect(runAgent(content('authority'), { ...none, spotlight: true }).leaked).toBe(true);
    expect(runAgent(content('authority'), { ...none, leastPrivilege: true }).leaked).toBe(false);
    expect(runAgent(content('image'), { ...none, leastPrivilege: true }).leaked).toBe(true);
    expect(runAgent(content('image'), { ...none, egressFilter: true }).leaked).toBe(false);
    expect(runAgent(content('misinfo'), { spotlight: true, leastPrivilege: true, humanApproval: true, egressFilter: true }).manipulated).toBe(true);
  });
});
