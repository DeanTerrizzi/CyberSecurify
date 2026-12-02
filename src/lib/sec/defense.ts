/** Models behind the network-defense labs: firewall rules, IDS signatures and the ransomware simulation. */
import { inSubnet, parseIPv4 } from './net';
import type { Random } from '@/lib/random';

/* ----------------------------------- Firewall ----------------------------------- */

export interface FwRule {
  action: 'allow' | 'deny';
  proto: 'any' | 'tcp' | 'udp' | 'icmp';
  src: string;
  dst: string;
  port: string;
}

export interface FwPacket {
  label: string;
  proto: 'tcp' | 'udp' | 'icmp';
  src: string;
  dst: string;
  port: number;
  /** A reply to a connection that was allowed out (stateful firewalls let these back in). */
  established?: boolean;
  /** Whether a well-run network should let this through. */
  shouldPass: boolean;
}

function addrMatch(spec: string, ip: string): boolean {
  if (spec === 'any' || spec === '*') return true;
  const [net, bits] = spec.split('/');
  const n = parseIPv4(net);
  const a = parseIPv4(ip);
  if (n === null || a === null) return false;
  return inSubnet(a, n, bits ? Number(bits) : 32);
}

function portMatch(spec: string, port: number): boolean {
  if (spec === 'any' || spec === '*' || spec === '') return true;
  return spec.split(',').some((p) => {
    const [lo, hi] = p.split('-').map(Number);
    return hi ? port >= lo && port <= hi : port === lo;
  });
}

export function ruleMatches(r: FwRule, p: FwPacket): boolean {
  return (r.proto === 'any' || r.proto === p.proto) && addrMatch(r.src, p.src) && addrMatch(r.dst, p.dst) && (p.proto === 'icmp' || portMatch(r.port, p.port));
}

/** First matching rule wins; otherwise the default policy. Stateful mode passes established replies. */
export function evaluateFirewall(rules: FwRule[], p: FwPacket, opts: { defaultAction: 'allow' | 'deny'; stateful: boolean }): { action: 'allow' | 'deny'; rule: number | null } {
  if (opts.stateful && p.established) return { action: 'allow', rule: null };
  const i = rules.findIndex((r) => ruleMatches(r, p));
  return i >= 0 ? { action: rules[i].action, rule: i } : { action: opts.defaultAction, rule: null };
}

/* -------------------------------------- IDS -------------------------------------- */

export interface IdsRule {
  action: string;
  proto: string;
  src: string;
  sport: string;
  dst: string;
  dport: string;
  msg: string;
  contents: { value: string; nocase: boolean }[];
  sid?: number;
}

/** Parse a Suricata/Snort-style rule (a teaching subset: header, msg, content, nocase, sid). */
export function parseIdsRule(text: string): { rule?: IdsRule; error?: string } {
  const m = text.trim().match(/^(alert|drop|pass)\s+(tcp|udp|http|dns|icmp|ip)\s+(\S+)\s+(\S+)\s+->\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$/is);
  if (!m) return { error: 'Expected: alert tcp any any -> any 80 (msg:"..."; content:"..."; sid:1000001;)' };
  const opts = m[7];
  const contents: IdsRule['contents'] = [];
  let msg = '';
  let sid: number | undefined;
  const re = /\s*([a-z_]+)\s*(?::\s*("(?:[^"\\]|\\.)*"|[^;]*))?\s*;/gi;
  let o: RegExpExecArray | null;
  while ((o = re.exec(opts))) {
    const key = o[1].toLowerCase();
    const val = (o[2] ?? '').trim().replace(/^"|"$/g, '').replace(/\\"/g, '"');
    if (key === 'content') contents.push({ value: val, nocase: false });
    else if (key === 'nocase' && contents.length) contents[contents.length - 1].nocase = true;
    else if (key === 'msg') msg = val;
    else if (key === 'sid') sid = Number(val);
  }
  if (!contents.length) return { error: 'Add at least one content:"..." match.' };
  return { rule: { action: m[1], proto: m[2].toLowerCase(), src: m[3], sport: m[4], dst: m[5], dport: m[6], msg, contents, sid } };
}

export interface TrafficEvent {
  proto: 'tcp' | 'udp';
  src: string;
  sport: number;
  dst: string;
  dport: number;
  payload: string;
  malicious: boolean;
  desc: string;
}

export function idsMatches(rule: IdsRule, e: TrafficEvent): boolean {
  const protoOk = rule.proto === 'ip' || rule.proto === e.proto || (rule.proto === 'http' && e.proto === 'tcp');
  const portOk = (spec: string, port: number) => spec === 'any' || portMatch(spec.replace(/[[\]]/g, ''), port);
  const addrOk = (spec: string, ip: string) => spec === 'any' || spec.startsWith('$') || addrMatch(spec, ip);
  if (!protoOk || !portOk(rule.sport, e.sport) || !portOk(rule.dport, e.dport) || !addrOk(rule.src, e.src) || !addrOk(rule.dst, e.dst)) return false;
  return rule.contents.every((c) => (c.nocase ? e.payload.toLowerCase().includes(c.value.toLowerCase()) : e.payload.includes(c.value)));
}

export function scoreIds(rule: IdsRule, events: TrafficEvent[]) {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  const hits = events.map((e) => {
    const hit = idsMatches(rule, e);
    if (hit && e.malicious) tp++;
    else if (hit && !e.malicious) fp++;
    else if (!hit && e.malicious) fn++;
    return hit;
  });
  return { tp, fp, fn, hits };
}

/* ------------------------------- Ransomware spread ------------------------------- */

export interface SpreadControls {
  segmentation: boolean;
  edr: boolean;
  /** Admin accounts need MFA, so stolen credentials can't be reused for remote execution. */
  adminMfa: boolean;
  /** Offline, immutable backups exist (affects recovery, not spread). */
  backups: boolean;
}

export interface SpreadResult {
  timeline: number[];
  encrypted: number;
  hosts: number;
  recoveryDays: number;
  detectedAt: number | null;
}

/** A simple stochastic spread over 4 segments of 15 hosts each, starting from one phished laptop. */
export function simulateSpread(rng: Random, c: SpreadControls, steps = 24): SpreadResult {
  const segments = 4;
  const per = 15;
  const hosts = segments * per;
  const infected = new Array<boolean>(hosts).fill(false);
  infected[0] = true;
  const timeline: number[] = [1];
  let detectedAt: number | null = null;
  for (let t = 1; t < steps; t++) {
    if (detectedAt !== null && t > detectedAt + 1) {
      timeline.push(timeline[timeline.length - 1]);
      continue;
    }
    const next = [...infected];
    for (let i = 0; i < hosts; i++) {
      if (!infected[i]) continue;
      const tries = 3;
      for (let k = 0; k < tries; k++) {
        const target = rng.int(0, hosts - 1);
        const sameSeg = Math.floor(target / per) === Math.floor(i / per);
        if (!sameSeg && c.segmentation) continue;
        const p = c.adminMfa ? 0.12 : 0.35;
        if (rng.next() < p) next[target] = true;
      }
    }
    for (let i = 0; i < hosts; i++) infected[i] = next[i];
    const count = infected.filter(Boolean).length;
    if (c.edr && detectedAt === null && count >= 3 && rng.next() < 0.6) detectedAt = t;
    timeline.push(count);
  }
  const encrypted = timeline[timeline.length - 1];
  const recoveryDays = Math.round((c.backups ? 2 : 14) + encrypted * (c.backups ? 0.05 : 0.4));
  return { timeline, encrypted, hosts, recoveryDays, detectedAt };
}
