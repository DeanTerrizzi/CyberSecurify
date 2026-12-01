/**
 * Port & Protocol Sprint: quick-fire recall of the default ports, Windows event IDs, logon types and
 * protocol facts that show up in every SOC, network and pentest interview.
 */
import type { Random } from '@/lib/random';

export interface SprintQuestion {
  prompt: string;
  options: string[];
  answer: string;
  explanation: string;
  /** For the results list. */
  kind: 'port' | 'service' | 'event' | 'logon' | 'fact';
}

/** Default ports. `proto` is the usual transport; `note` is shown after answering. */
export const PORTS: { port: number; service: string; proto: 'TCP' | 'UDP' | 'TCP/UDP'; note: string }[] = [
  { port: 20, service: 'FTP data (active mode)', proto: 'TCP', note: 'FTP uses 21 for commands and, in active mode, 20 for data.' },
  { port: 21, service: 'FTP', proto: 'TCP', note: 'FTP sends credentials in cleartext; prefer SFTP (over SSH) or FTPS.' },
  { port: 22, service: 'SSH', proto: 'TCP', note: 'SSH also carries SFTP and SCP.' },
  { port: 23, service: 'Telnet', proto: 'TCP', note: 'Cleartext remote shell. Still found on old network gear and IoT.' },
  { port: 25, service: 'SMTP (server-to-server mail)', proto: 'TCP', note: 'Mail clients submit on 587 (or 465 with implicit TLS).' },
  { port: 53, service: 'DNS', proto: 'TCP/UDP', note: 'DNS queries normally use UDP; TCP is used for zone transfers and large answers.' },
  { port: 67, service: 'DHCP server', proto: 'UDP', note: 'DHCP servers listen on UDP 67; clients use UDP 68.' },
  { port: 69, service: 'TFTP', proto: 'UDP', note: 'Trivial FTP: no authentication at all. Used for network boot and device configs.' },
  { port: 80, service: 'HTTP', proto: 'TCP', note: 'Unencrypted web traffic.' },
  { port: 88, service: 'Kerberos', proto: 'TCP/UDP', note: 'Domain controllers answer Kerberos on 88.' },
  { port: 110, service: 'POP3', proto: 'TCP', note: 'POP3 over TLS is 995.' },
  { port: 123, service: 'NTP', proto: 'UDP', note: 'Accurate time matters for logs, Kerberos and certificates.' },
  { port: 135, service: 'Microsoft RPC endpoint mapper', proto: 'TCP', note: 'Used by DCOM, WMI and many Windows services.' },
  { port: 139, service: 'NetBIOS session service', proto: 'TCP', note: 'Legacy SMB over NetBIOS; modern SMB uses 445 directly.' },
  { port: 143, service: 'IMAP', proto: 'TCP', note: 'IMAP over TLS is 993.' },
  { port: 161, service: 'SNMP', proto: 'UDP', note: 'SNMP v1/v2c use cleartext "community strings"; v3 adds authentication and encryption. Traps go to 162.' },
  { port: 389, service: 'LDAP', proto: 'TCP/UDP', note: 'LDAP over TLS (LDAPS) is 636.' },
  { port: 443, service: 'HTTPS', proto: 'TCP', note: 'HTTP over TLS. HTTP/3 runs over QUIC on UDP 443.' },
  { port: 445, service: 'SMB', proto: 'TCP', note: 'File sharing on Windows. EternalBlue (MS17-010) and WannaCry spread over 445.' },
  { port: 465, service: 'SMTPS (implicit TLS submission)', proto: 'TCP', note: 'Submission with TLS from the first byte; 587 uses STARTTLS.' },
  { port: 500, service: 'IPsec IKE', proto: 'UDP', note: 'IKE negotiates IPsec VPNs; NAT traversal uses UDP 4500.' },
  { port: 502, service: 'Modbus/TCP', proto: 'TCP', note: 'An industrial control protocol with no authentication.' },
  { port: 514, service: 'Syslog', proto: 'UDP', note: 'Classic syslog is UDP 514; syslog over TLS uses TCP 6514.' },
  { port: 587, service: 'SMTP submission', proto: 'TCP', note: 'Where mail clients submit outgoing mail, usually with STARTTLS.' },
  { port: 636, service: 'LDAPS', proto: 'TCP', note: 'LDAP over TLS.' },
  { port: 993, service: 'IMAPS', proto: 'TCP', note: 'IMAP over TLS.' },
  { port: 995, service: 'POP3S', proto: 'TCP', note: 'POP3 over TLS.' },
  { port: 1194, service: 'OpenVPN', proto: 'UDP', note: 'OpenVPN’s default port (UDP by default, TCP also possible).' },
  { port: 1433, service: 'Microsoft SQL Server', proto: 'TCP', note: 'A database should never face the internet.' },
  { port: 1521, service: 'Oracle Database listener', proto: 'TCP', note: 'Oracle’s TNS listener.' },
  { port: 1883, service: 'MQTT', proto: 'TCP', note: 'An IoT messaging protocol; MQTT over TLS is 8883.' },
  { port: 2049, service: 'NFS', proto: 'TCP/UDP', note: 'Network File System. Look for exports with no_root_squash.' },
  { port: 2375, service: 'Docker API (unencrypted)', proto: 'TCP', note: 'An exposed Docker API gives root on the host. TLS is 2376.' },
  { port: 3268, service: 'Active Directory Global Catalog', proto: 'TCP', note: 'LDAP queries across the whole forest; 3269 with TLS.' },
  { port: 3306, service: 'MySQL', proto: 'TCP', note: 'MySQL and MariaDB.' },
  { port: 3389, service: 'RDP', proto: 'TCP', note: 'Remote Desktop: a favourite target for password spraying and ransomware crews.' },
  { port: 5432, service: 'PostgreSQL', proto: 'TCP', note: 'Postgres’ default port.' },
  { port: 5900, service: 'VNC', proto: 'TCP', note: 'Remote desktop for many systems; often weakly protected.' },
  { port: 5985, service: 'WinRM (HTTP)', proto: 'TCP', note: 'PowerShell remoting; 5986 is WinRM over HTTPS.' },
  { port: 6379, service: 'Redis', proto: 'TCP', note: 'Old Redis versions had no password by default.' },
  { port: 6443, service: 'Kubernetes API server', proto: 'TCP', note: 'The control plane of a Kubernetes cluster.' },
  { port: 8080, service: 'HTTP alternate / proxies', proto: 'TCP', note: 'Common for app servers, admin consoles and proxies.' },
  { port: 9200, service: 'Elasticsearch', proto: 'TCP', note: 'Exposed, unauthenticated Elasticsearch clusters have leaked billions of records.' },
  { port: 10250, service: 'Kubernetes kubelet API', proto: 'TCP', note: 'If anonymous access is enabled, it can run commands in pods.' },
  { port: 11211, service: 'Memcached', proto: 'TCP/UDP', note: 'Exposed memcached over UDP powered record-breaking reflection DDoS attacks in 2018.' },
  { port: 27017, service: 'MongoDB', proto: 'TCP', note: 'MongoDB’s default port.' },
  { port: 51820, service: 'WireGuard', proto: 'UDP', note: 'WireGuard’s conventional default port.' },
];

/** Windows event IDs every SOC analyst should know. */
export const EVENTS: { id: number; log: string; meaning: string }[] = [
  { id: 4624, log: 'Security', meaning: 'An account successfully logged on' },
  { id: 4625, log: 'Security', meaning: 'An account failed to log on' },
  { id: 4634, log: 'Security', meaning: 'An account was logged off' },
  { id: 4648, log: 'Security', meaning: 'A logon was attempted using explicit credentials' },
  { id: 4672, log: 'Security', meaning: 'Special privileges assigned to a new logon (an admin-level logon)' },
  { id: 4688, log: 'Security', meaning: 'A new process has been created' },
  { id: 4697, log: 'Security', meaning: 'A service was installed in the system' },
  { id: 4720, log: 'Security', meaning: 'A user account was created' },
  { id: 4724, log: 'Security', meaning: 'An attempt was made to reset an account’s password' },
  { id: 4728, log: 'Security', meaning: 'A member was added to a security-enabled global group' },
  { id: 4732, log: 'Security', meaning: 'A member was added to a security-enabled local group' },
  { id: 4740, log: 'Security', meaning: 'A user account was locked out' },
  { id: 4768, log: 'Security', meaning: 'A Kerberos authentication ticket (TGT) was requested' },
  { id: 4769, log: 'Security', meaning: 'A Kerberos service ticket was requested' },
  { id: 4771, log: 'Security', meaning: 'Kerberos pre-authentication failed' },
  { id: 4776, log: 'Security', meaning: 'The computer attempted to validate an account’s credentials (NTLM)' },
  { id: 1102, log: 'Security', meaning: 'The audit log was cleared' },
  { id: 7045, log: 'System', meaning: 'A new service was installed' },
];

/** Logon types in event 4624. */
export const LOGON_TYPES: { type: number; name: string }[] = [
  { type: 2, name: 'Interactive (at the keyboard)' },
  { type: 3, name: 'Network (e.g. accessing a file share)' },
  { type: 4, name: 'Batch (scheduled task)' },
  { type: 5, name: 'Service' },
  { type: 7, name: 'Unlock' },
  { type: 8, name: 'NetworkCleartext' },
  { type: 9, name: 'NewCredentials (runas /netonly)' },
  { type: 10, name: 'RemoteInteractive (RDP)' },
  { type: 11, name: 'CachedInteractive' },
];

/** Fixed multiple-choice facts. The first option is correct; options are shuffled when asked. */
export const FACTS: { prompt: string; options: [string, string, string, string]; explanation: string }[] = [
  { prompt: 'The TCP three-way handshake is…', options: ['SYN, SYN-ACK, ACK', 'SYN, ACK, FIN', 'ACK, SYN, SYN-ACK', 'SYN, RST, ACK'], explanation: 'The client sends SYN, the server answers SYN-ACK, the client finishes with ACK.' },
  { prompt: 'How many bits are in an IPv4 address?', options: ['32', '48', '64', '128'], explanation: 'IPv4 addresses are 32 bits; IPv6 addresses are 128 bits; MAC addresses are 48 bits.' },
  { prompt: 'How many bits are in an IPv6 address?', options: ['128', '64', '96', '256'], explanation: 'IPv6 addresses are 128 bits, usually split into a 64-bit network prefix and a 64-bit interface ID.' },
  { prompt: 'How many usable host addresses does a /24 IPv4 network have?', options: ['254', '256', '255', '252'], explanation: '2^8 = 256 addresses, minus the network and broadcast addresses.' },
  { prompt: 'Which range is NOT private (RFC 1918) address space?', options: ['172.32.0.0/16', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'], explanation: 'The /12 private block runs from 172.16.0.0 to 172.31.255.255, so 172.32.x.x is public.' },
  { prompt: 'An address starting 169.254 usually means…', options: ['The host could not get a DHCP lease', 'It is a loopback address', 'It is a multicast address', 'It is carrier-grade NAT'], explanation: '169.254.0.0/16 is link-local (APIPA): what a host gives itself when DHCP fails.' },
  { prompt: 'Which TTL most suggests a Windows host replied?', options: ['128 (or a little less)', '64', '255', '32'], explanation: 'Windows starts at 128, Linux and macOS at 64, much network gear at 255. Each router hop subtracts one.' },
  { prompt: 'A ping (ICMP echo request) is ICMP type…', options: ['8', '0', '3', '11'], explanation: 'Echo request is type 8 and echo reply type 0. Type 3 is destination unreachable; 11 is time exceeded (used by traceroute).' },
  { prompt: 'What is the minimum size of a TCP header?', options: ['20 bytes', '8 bytes', '40 bytes', '60 bytes'], explanation: 'TCP and IPv4 headers are both at least 20 bytes; UDP’s header is always 8 bytes.' },
  { prompt: 'HTTP 401 vs 403: which is right?', options: ['401 = not authenticated, 403 = authenticated but not allowed', '401 = not allowed, 403 = not authenticated', 'Both mean the page is missing', '401 = server error, 403 = client error'], explanation: '401 Unauthorized really means "who are you?"; 403 Forbidden means "I know who you are, and no."' },
  { prompt: 'Where are Linux password hashes stored?', options: ['/etc/shadow', '/etc/passwd', '/etc/group', '/var/log/auth.log'], explanation: '/etc/passwd is world-readable and holds account details; the hashes live in /etc/shadow, readable only by root.' },
  { prompt: 'Which UID belongs to root on Linux?', options: ['0', '1', '1000', '65534'], explanation: 'UID 0 is root. Regular users usually start at 1000; 65534 is nobody.' },
  { prompt: 'chmod 4755 sets which special bit?', options: ['SUID', 'SGID', 'Sticky bit', 'Immutable'], explanation: 'The leading 4 is SUID (2 is SGID, 1 the sticky bit). A SUID program runs with its owner’s privileges, a classic privilege-escalation route.' },
  { prompt: 'How long is a SHA-256 digest in hex?', options: ['64 characters', '32 characters', '40 characters', '128 characters'], explanation: '256 bits = 32 bytes = 64 hex characters. MD5 is 32 hex characters and SHA-1 40.' },
  { prompt: 'What is AES’s block size?', options: ['128 bits', '256 bits', '64 bits', 'It depends on the key size'], explanation: 'AES always uses 128-bit blocks; only the key can be 128, 192 or 256 bits.' },
  { prompt: 'The most common RSA public exponent is…', options: ['65537', '3', '17', '1024'], explanation: '65537 = 2^16 + 1: prime, fast to use, and avoids the small-exponent pitfalls of e = 3.' },
  { prompt: 'A full TLS 1.3 handshake takes how many round trips?', options: ['1', '2', '3', '0'], explanation: 'TLS 1.3 needs one round trip (TLS 1.2 needed two). Resumed sessions can send 0-RTT data, which is replayable.' },
  { prompt: 'Which DNS record maps a name to an IPv6 address?', options: ['AAAA', 'A', 'PTR', 'MX'], explanation: 'A is IPv4, AAAA is IPv6, PTR is reverse lookup, MX names mail servers.' },
  { prompt: 'Which DNS record helps receivers verify a sender with SPF?', options: ['TXT', 'MX', 'CNAME', 'SRV'], explanation: 'SPF, DKIM keys and DMARC policies are all published as TXT records.' },
  { prompt: 'Which Sysmon event ID records process creation?', options: ['1', '3', '11', '22'], explanation: 'Sysmon 1 is process creation, 3 network connection, 11 file creation, 22 DNS query.' },
  { prompt: 'Which Sysmon event ID records a DNS query?', options: ['22', '1', '10', '13'], explanation: 'Sysmon 22 logs DNS queries; 10 is process access (e.g. LSASS), 13 a registry value set.' },
  { prompt: 'Which protocol does traceroute on Linux send by default?', options: ['UDP', 'ICMP echo', 'TCP SYN', 'ARP'], explanation: 'Linux traceroute sends UDP probes to high ports by default; Windows tracert uses ICMP echo.' },
  { prompt: 'ARP maps…', options: ['IP addresses to MAC addresses', 'Names to IP addresses', 'Ports to services', 'MAC addresses to switch ports'], explanation: 'ARP resolves an IPv4 address to a MAC address on the local network; DNS resolves names.' },
  { prompt: 'Which HTTP response header tells browsers to use only HTTPS for a site?', options: ['Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options', 'Access-Control-Allow-Origin'], explanation: 'HSTS (Strict-Transport-Security) stops downgrade to plain HTTP for the max-age period.' },
  { prompt: 'Which cookie attribute stops JavaScript from reading a cookie?', options: ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/'], explanation: 'HttpOnly hides the cookie from document.cookie; Secure sends it only over HTTPS; SameSite limits cross-site sending.' },
];

const shuffle = <T,>(r: Random, xs: readonly T[]): T[] => {
  const a = [...xs];
  for (let i = a.length - 1; i > 0; i--) {
    const j = r.int(0, i);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
};

function pickOthers<T>(r: Random, pool: readonly T[], exclude: T, n: number, key: (x: T) => string): T[] {
  const seen = new Set([key(exclude)]);
  const out: T[] = [];
  for (const x of shuffle(r, pool)) {
    if (out.length === n) break;
    if (seen.has(key(x))) continue;
    seen.add(key(x));
    out.push(x);
  }
  return out;
}

const label = (p: (typeof PORTS)[number]) => `${p.port}/${p.proto === 'UDP' ? 'udp' : 'tcp'}`;

export function sprintQuestion(r: Random): SprintQuestion {
  const kind = r.next();
  if (kind < 0.3) {
    const p = r.choice(PORTS);
    const others = pickOthers(r, PORTS, p, 3, (x) => x.service);
    return {
      kind: 'service',
      prompt: `What usually listens on ${label(p)}?`,
      options: shuffle(r, [p.service, ...others.map((o) => o.service)]),
      answer: p.service,
      explanation: `${p.port} is ${p.service}. ${p.note}`,
    };
  }
  if (kind < 0.55) {
    const p = r.choice(PORTS);
    const others = pickOthers(r, PORTS, p, 3, (x) => String(x.port));
    return {
      kind: 'port',
      prompt: `Default port for ${p.service}?`,
      options: shuffle(r, [String(p.port), ...others.map((o) => String(o.port))]),
      answer: String(p.port),
      explanation: `${p.service} uses ${p.proto} ${p.port}. ${p.note}`,
    };
  }
  if (kind < 0.72) {
    const e = r.choice(EVENTS);
    const others = pickOthers(r, EVENTS, e, 3, (x) => x.meaning);
    const reverse = r.next() < 0.5;
    if (reverse) {
      return {
        kind: 'event',
        prompt: `Which event ID means: “${e.meaning}”?`,
        options: shuffle(r, [String(e.id), ...others.map((o) => String(o.id))]),
        answer: String(e.id),
        explanation: `${e.id} (${e.log} log): ${e.meaning}.`,
      };
    }
    return {
      kind: 'event',
      prompt: `Windows event ${e.id} (${e.log} log) means…`,
      options: shuffle(r, [e.meaning, ...others.map((o) => o.meaning)]),
      answer: e.meaning,
      explanation: `${e.id}: ${e.meaning}.`,
    };
  }
  if (kind < 0.8) {
    const l = r.choice(LOGON_TYPES);
    const others = pickOthers(r, LOGON_TYPES, l, 3, (x) => x.name);
    return {
      kind: 'logon',
      prompt: `In event 4624, logon type ${l.type} is…`,
      options: shuffle(r, [l.name, ...others.map((o) => o.name)]),
      answer: l.name,
      explanation: `Logon type ${l.type} = ${l.name}. Type 10 is RDP; type 3 is network access such as SMB.`,
    };
  }
  const f = r.choice(FACTS);
  return { kind: 'fact', prompt: f.prompt, options: shuffle(r, f.options), answer: f.options[0], explanation: f.explanation };
}
