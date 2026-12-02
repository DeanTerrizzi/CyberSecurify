/** IPv4 and packet helpers for the networking labs: CIDR maths, checksums and real packet bytes. */

export function parseIPv4(s: string): number | null {
  const m = s.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

export const formatIPv4 = (n: number) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');

export function maskFor(prefix: number): number {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

export interface CidrInfo {
  network: number;
  broadcast: number;
  mask: number;
  wildcard: number;
  prefix: number;
  total: number;
  usable: number;
  firstHost: number;
  lastHost: number;
}

export function cidrInfo(ip: number, prefix: number): CidrInfo {
  const mask = maskFor(prefix);
  const network = (ip & mask) >>> 0;
  const wildcard = ~mask >>> 0;
  const broadcast = (network | wildcard) >>> 0;
  const total = 2 ** (32 - prefix);
  // /31 (point-to-point, RFC 3021) and /32 use every address.
  const usable = prefix >= 31 ? total : total - 2;
  const firstHost = prefix >= 31 ? network : network + 1;
  const lastHost = prefix >= 31 ? broadcast : broadcast - 1;
  return { network, broadcast, mask, wildcard, prefix, total, usable, firstHost, lastHost };
}

export function inSubnet(ip: number, network: number, prefix: number): boolean {
  const mask = maskFor(prefix);
  return ((ip & mask) >>> 0) === ((network & mask) >>> 0);
}

export const toBits = (n: number) => n.toString(2).padStart(32, '0');

export function classify(ip: number): string {
  const inR = (net: string, p: number) => inSubnet(ip, parseIPv4(net)!, p);
  if (inR('10.0.0.0', 8) || inR('172.16.0.0', 12) || inR('192.168.0.0', 16)) return 'Private (RFC 1918)';
  if (inR('127.0.0.0', 8)) return 'Loopback';
  if (inR('169.254.0.0', 16)) return 'Link-local (no DHCP lease)';
  if (inR('100.64.0.0', 10)) return 'Carrier-grade NAT';
  if (inR('192.0.2.0', 24) || inR('198.51.100.0', 24) || inR('203.0.113.0', 24)) return 'Documentation (RFC 5737)';
  if (inR('224.0.0.0', 4)) return 'Multicast';
  if (inR('0.0.0.0', 8)) return '"This network"';
  return 'Public';
}

/** The Internet checksum: one's-complement sum of 16-bit words (RFC 1071). */
export function internetChecksum(bytes: Uint8Array): number {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += (bytes[i] << 8) | (bytes[i + 1] ?? 0);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return ~sum & 0xffff;
}

export interface PacketField {
  layer: 'Ethernet' | 'IPv4' | 'TCP' | 'UDP' | 'ICMP' | 'Payload';
  name: string;
  offset: number;
  length: number;
  value: string;
}

export interface PacketSpec {
  srcIp: string;
  dstIp: string;
  ttl: number;
  proto: 'tcp' | 'udp' | 'icmp';
  srcPort: number;
  dstPort: number;
  flags: string[];
  seq: number;
  payload: string;
}

const TCP_FLAGS: Record<string, number> = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16, URG: 32 };
const PROTO_NUM = { tcp: 6, udp: 17, icmp: 1 } as const;

/** Build an Ethernet + IPv4 + TCP/UDP/ICMP frame with correct lengths and checksums. */
export function buildPacket(spec: PacketSpec): { bytes: Uint8Array; fields: PacketField[] } {
  const payload = new TextEncoder().encode(spec.payload);
  const l4len = spec.proto === 'tcp' ? 20 : 8;
  const ipLen = 20 + l4len + payload.length;
  const bytes = new Uint8Array(14 + ipLen);
  const v = new DataView(bytes.buffer);
  const fields: PacketField[] = [];
  const add = (layer: PacketField['layer'], name: string, offset: number, length: number, value: string) => fields.push({ layer, name, offset, length, value });

  // Ethernet II (locally administered example MACs)
  bytes.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x03], 0);
  bytes.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x02], 6);
  v.setUint16(12, 0x0800);
  add('Ethernet', 'Destination MAC', 0, 6, '02:00:00:00:00:03');
  add('Ethernet', 'Source MAC', 6, 6, '02:00:00:00:00:02');
  add('Ethernet', 'EtherType', 12, 2, '0x0800 (IPv4)');

  // IPv4
  const ip = 14;
  const src = parseIPv4(spec.srcIp) ?? 0;
  const dst = parseIPv4(spec.dstIp) ?? 0;
  bytes[ip] = 0x45;
  v.setUint16(ip + 2, ipLen);
  v.setUint16(ip + 4, 0x1c46);
  v.setUint16(ip + 6, 0x4000);
  bytes[ip + 8] = Math.max(0, Math.min(255, spec.ttl));
  bytes[ip + 9] = PROTO_NUM[spec.proto];
  v.setUint32(ip + 12, src);
  v.setUint32(ip + 16, dst);
  v.setUint16(ip + 10, internetChecksum(bytes.subarray(ip, ip + 20)));
  add('IPv4', 'Version + header length', ip, 1, '4, 20 bytes');
  add('IPv4', 'Total length', ip + 2, 2, String(ipLen));
  add('IPv4', 'Identification', ip + 4, 2, '0x1c46');
  add('IPv4', 'Flags (DF)', ip + 6, 2, "Don't fragment");
  add('IPv4', 'TTL', ip + 8, 1, String(bytes[ip + 8]));
  add('IPv4', 'Protocol', ip + 9, 1, `${PROTO_NUM[spec.proto]} (${spec.proto.toUpperCase()})`);
  add('IPv4', 'Header checksum', ip + 10, 2, `0x${v.getUint16(ip + 10).toString(16).padStart(4, '0')}`);
  add('IPv4', 'Source address', ip + 12, 4, formatIPv4(src));
  add('IPv4', 'Destination address', ip + 16, 4, formatIPv4(dst));

  const l4 = ip + 20;
  bytes.set(payload, l4 + l4len);
  // Pseudo-header for TCP/UDP checksums.
  const pseudo = new Uint8Array(12 + l4len + payload.length);
  const pv = new DataView(pseudo.buffer);
  pv.setUint32(0, src);
  pv.setUint32(4, dst);
  pseudo[9] = PROTO_NUM[spec.proto];
  pv.setUint16(10, l4len + payload.length);

  if (spec.proto === 'tcp') {
    v.setUint16(l4, spec.srcPort);
    v.setUint16(l4 + 2, spec.dstPort);
    v.setUint32(l4 + 4, spec.seq >>> 0);
    v.setUint32(l4 + 8, spec.flags.includes('ACK') ? 1 : 0);
    const flagBits = spec.flags.reduce((n, f) => n | (TCP_FLAGS[f] ?? 0), 0);
    v.setUint16(l4 + 12, (5 << 12) | flagBits);
    v.setUint16(l4 + 14, 64240);
    pseudo.set(bytes.subarray(l4, l4 + l4len + payload.length), 12);
    v.setUint16(l4 + 16, internetChecksum(pseudo));
    add('TCP', 'Source port', l4, 2, String(spec.srcPort));
    add('TCP', 'Destination port', l4 + 2, 2, String(spec.dstPort));
    add('TCP', 'Sequence number', l4 + 4, 4, String(spec.seq >>> 0));
    add('TCP', 'Acknowledgment number', l4 + 8, 4, String(v.getUint32(l4 + 8)));
    add('TCP', 'Header length + flags', l4 + 12, 2, spec.flags.join(', ') || 'none');
    add('TCP', 'Window', l4 + 14, 2, '64240');
    add('TCP', 'Checksum', l4 + 16, 2, `0x${v.getUint16(l4 + 16).toString(16).padStart(4, '0')}`);
    add('TCP', 'Urgent pointer', l4 + 18, 2, '0');
  } else if (spec.proto === 'udp') {
    v.setUint16(l4, spec.srcPort);
    v.setUint16(l4 + 2, spec.dstPort);
    v.setUint16(l4 + 4, 8 + payload.length);
    pseudo.set(bytes.subarray(l4, l4 + 8 + payload.length), 12);
    v.setUint16(l4 + 6, internetChecksum(pseudo) || 0xffff);
    add('UDP', 'Source port', l4, 2, String(spec.srcPort));
    add('UDP', 'Destination port', l4 + 2, 2, String(spec.dstPort));
    add('UDP', 'Length', l4 + 4, 2, String(8 + payload.length));
    add('UDP', 'Checksum', l4 + 6, 2, `0x${v.getUint16(l4 + 6).toString(16).padStart(4, '0')}`);
  } else {
    bytes[l4] = 8;
    bytes[l4 + 1] = 0;
    v.setUint16(l4 + 4, 0x0001);
    v.setUint16(l4 + 6, spec.seq & 0xffff);
    v.setUint16(l4 + 2, internetChecksum(bytes.subarray(l4, l4 + 8 + payload.length)));
    add('ICMP', 'Type', l4, 1, '8 (echo request)');
    add('ICMP', 'Code', l4 + 1, 1, '0');
    add('ICMP', 'Checksum', l4 + 2, 2, `0x${v.getUint16(l4 + 2).toString(16).padStart(4, '0')}`);
    add('ICMP', 'Identifier', l4 + 4, 2, '1');
    add('ICMP', 'Sequence', l4 + 6, 2, String(spec.seq & 0xffff));
  }
  if (payload.length) add('Payload', 'Data', l4 + l4len, payload.length, JSON.stringify(spec.payload));
  return { bytes, fields };
}

/** Verify a header's checksum: summing it including the checksum field gives 0. */
export const checksumValid = (header: Uint8Array) => internetChecksum(header) === 0;
