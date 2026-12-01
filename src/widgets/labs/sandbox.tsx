import { useCallback, useEffect, useState } from 'react';
import { Binary, Play, Square } from 'lucide-react';
import { CodeEditor } from '@/components/CodeEditor';
import { OutputConsole, PythonStatusPill } from '@/components/CodeExercise';
import { CompiledOutput, CompilerConsentCard } from '@/components/CompiledExercise';
import { Button, Segmented, Toggle } from '@/components/ui';
import { compiledAssembly, runCompiled, type CompileResponse, type OptLevel } from '@/lib/compiled';
import { python, type RunResult } from '@/lib/python';
import { useProgress } from '@/store/progress';
import { Note, type WidgetProps } from '../common';

const PY_EXAMPLES: Record<string, { label: string; code: string }> = {
  hashing: {
    label: 'Hashing',
    code: `import hashlib

# Change one character and the whole digest changes (the avalanche effect).
for msg in [b"transfer $100 to alice", b"transfer $900 to alice"]:
    print(hashlib.sha256(msg).hexdigest(), msg.decode())

# Hashes are one-way, but fast hashes of short secrets are easy to brute-force.
target = hashlib.sha256(b"4821").hexdigest()
pin = next(f"{i:04d}" for i in range(10_000) if hashlib.sha256(f"{i:04d}".encode()).hexdigest() == target)
print("4-digit PIN recovered from its SHA-256 hash:", pin)
`,
  },
  crypto: {
    label: 'AES-GCM',
    code: `import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)                 # never reuse a nonce with the same key
aead = AESGCM(key)
ct = aead.encrypt(nonce, b"meet at the usual place", b"header: msg-42")
print("ciphertext + tag:", ct.hex())
print("decrypted:", aead.decrypt(nonce, ct, b"header: msg-42"))

# Flip one bit: authenticated encryption refuses to decrypt tampered data.
tampered = bytearray(ct); tampered[0] ^= 1
try:
    aead.decrypt(nonce, bytes(tampered), b"header: msg-42")
except Exception as e:
    print("tampering detected:", type(e).__name__)
`,
  },
  logs: {
    label: 'Log hunting',
    code: `import re
from collections import Counter

log = """Dec  1 03:10:02 web1 sshd[811]: Failed password for root from 203.0.113.7 port 51022 ssh2
Dec  1 03:10:04 web1 sshd[811]: Failed password for root from 203.0.113.7 port 51023 ssh2
Dec  1 03:10:05 web1 sshd[812]: Failed password for invalid user admin from 203.0.113.7 port 51030 ssh2
Dec  1 03:11:40 web1 sshd[830]: Accepted publickey for deploy from 10.0.0.5 port 40112 ssh2
Dec  1 03:12:01 web1 sshd[841]: Failed password for alice from 198.51.100.23 port 60001 ssh2
Dec  1 03:12:09 web1 sshd[845]: Accepted password for alice from 198.51.100.23 port 60002 ssh2"""

failed = Counter(re.findall(r"Failed password for (?:invalid user )?\\S+ from (\\S+)", log))
accepted = re.findall(r"Accepted \\S+ for (\\S+) from (\\S+)", log)
print("failures per source IP:", dict(failed))
for user, ip in accepted:
    if failed.get(ip):
        print(f"ALERT: {user} logged in from {ip} after {failed[ip]} failure(s)")
`,
  },
  sqli: {
    label: 'SQL injection',
    code: `import sqlite3

db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE users (name TEXT, password TEXT)")
db.executemany("INSERT INTO users VALUES (?, ?)", [("admin", "s3cret!"), ("bob", "hunter2")])

def login_vulnerable(name, pw):
    q = f"SELECT name FROM users WHERE name = '{name}' AND password = '{pw}'"
    return db.execute(q).fetchall()

def login_safe(name, pw):
    return db.execute("SELECT name FROM users WHERE name = ? AND password = ?", (name, pw)).fetchall()

payload = "' OR '1'='1"
print("vulnerable:", login_vulnerable("anyone", payload))
print("safe:      ", login_safe("anyone", payload))
`,
  },
  packet: {
    label: 'Parse a packet',
    code: `import struct, socket

# An IPv4 + TCP SYN packet, as raw bytes (header only).
raw = bytes.fromhex("45000028abcd40004006" "0000" "0a000002" "0a000003" "9c400016" "00000000" "00000000" "50022000" "00000000")

ver_ihl, tos, total, ident, frag, ttl, proto, csum, src, dst = struct.unpack("!BBHHHBBH4s4s", raw[:20])
print(f"IPv{ver_ihl >> 4}, header {4 * (ver_ihl & 15)} bytes, TTL {ttl}, protocol {proto} (6 = TCP)")
print("from", socket.inet_ntoa(src), "to", socket.inet_ntoa(dst))

sport, dport, seq, ack, off_flags = struct.unpack("!HHIIH", raw[20:34])
flags = off_flags & 0x3F
names = [n for bit, n in [(1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG")] if flags & bit]
print(f"TCP {sport} -> {dport}, flags {names}")
`,
  },
};

const C_EXAMPLES: Record<string, { label: string; code: string; flags: { asan: boolean; ubsan: boolean; protector: boolean } }> = {
  overflow: {
    label: 'Stack overflow',
    flags: { asan: false, ubsan: false, protector: false },
    code: `#include <stdio.h>
#include <string.h>

int main(void) {
    char name[8];
    const char *input = "AAAAAAAAAAAAAAAA";   /* 16 bytes into an 8-byte buffer */
    strcpy(name, input);                      /* no bounds check */
    printf("hello %s\\n", name);
    return 0;
}
/* Run it as is: it may "work" while corrupting memory silently.
   Then switch on AddressSanitizer and run it again. */
`,
  },
  format: {
    label: 'Format string',
    flags: { asan: false, ubsan: false, protector: true },
    code: `#include <stdio.h>

int main(void) {
    int secret = 0x5EC12E7;
    const char *user_input = "%x %x %x %x %x %x";   /* attacker-controlled */
    printf(user_input);    /* BUG: user input used as the format string */
    printf("\\n");
    printf("%s\\n", user_input);   /* the fix: a constant format */
    (void)secret;
    return 0;
}
`,
  },
  integer: {
    label: 'Integer overflow',
    flags: { asan: false, ubsan: true, protector: true },
    code: `#include <stdio.h>
#include <limits.h>

int main(void) {
    int balance = INT_MAX;          /* 2,147,483,647 */
    balance = balance + 1;          /* signed overflow: undefined behaviour */
    printf("balance after deposit: %d\\n", balance);

    unsigned short len = 65535;
    len += 2;                       /* unsigned wraparound is defined, but often a bug */
    printf("length wrapped to %u\\n", len);
    return 0;
}
`,
  },
  safe: {
    label: 'Bounded copy',
    flags: { asan: true, ubsan: true, protector: true },
    code: `#include <stdio.h>

int main(void) {
    char name[8];
    const char *input = "AAAAAAAAAAAAAAAA";
    /* snprintf never writes more than sizeof name bytes, and always terminates. */
    int needed = snprintf(name, sizeof name, "%s", input);
    printf("stored \\"%s\\" (input needed %d bytes, truncated safely)\\n", name, needed + 1);
    return 0;
}
`,
  },
};

export function PythonSandbox(props: WidgetProps) {
  const [example, setExample] = useState('hashing');
  const [code, setCode] = useState(PY_EXAMPLES.hashing.code);
  const [output, setOutput] = useState('');
  const [result, setResult] = useState<RunResult | null>(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    python.warmUp();
  }, []);

  const run = useCallback(async () => {
    if (running) return;
    setRunning(true);
    setOutput('');
    setResult(null);
    const res = await python.run(code, { onOutput: (t) => setOutput((o) => o + t), timeoutMs: 120000 });
    setResult(res);
    setRunning(false);
  }, [code, running]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <Segmented
          size="sm"
          value={example}
          onChange={(k) => {
            setExample(k);
            setCode(PY_EXAMPLES[k].code);
          }}
          options={Object.entries(PY_EXAMPLES).map(([k, v]) => ({ value: k, label: v.label }))}
        />
        <div className="ml-auto">
          <PythonStatusPill />
        </div>
      </div>
      <CodeEditor value={code} onChange={setCode} onRun={() => void run()} minHeight={props.compact ? '200px' : '320px'} maxHeight="560px" />
      <div className="flex items-center gap-2">
        <Button variant="primary" onClick={() => void run()} disabled={running}>
          <Play className="h-4 w-4" /> Run
        </Button>
        {running && (
          <Button variant="ghost" onClick={() => python.stop()}>
            <Square className="h-4 w-4" /> Stop
          </Button>
        )}
        <span className="text-xs text-faint">
          <span className="keyboard-hint">⌘/Ctrl + Enter runs. </span>Runs locally. The standard library is ready; packages such as cryptography, bcrypt, DuckDB and scikit-learn download once, the first time you import them.
        </span>
      </div>
      <OutputConsole output={output} result={result} running={running} />
    </div>
  );
}

export function CSandbox(props: WidgetProps) {
  const allowed = useProgress((s) => s.settings.compilerExplorer);
  const setSettings = useProgress((s) => s.setSettings);
  const start = typeof props.example === 'string' && props.example in C_EXAMPLES ? props.example : 'overflow';
  const [example, setExample] = useState<string>(start);
  const [code, setCode] = useState(C_EXAMPLES[start].code);
  const [asan, setAsan] = useState(C_EXAMPLES[start].flags.asan);
  const [ubsan, setUbsan] = useState(C_EXAMPLES[start].flags.ubsan);
  const [protector, setProtector] = useState(C_EXAMPLES[start].flags.protector);
  const [opt, setOpt] = useState<OptLevel>('-O0');
  const [res, setRes] = useState<CompileResponse | null>(null);
  const [running, setRunning] = useState<'run' | 'asm' | null>(null);
  const [pending, setPending] = useState<'run' | 'asm' | null>(null);

  const flags = () => {
    const f = ['-g', '-Wall'];
    if (asan && ubsan) f.push('-fsanitize=address,undefined');
    else if (asan) f.push('-fsanitize=address');
    else if (ubsan) f.push('-fsanitize=undefined');
    if (asan) f.push('-fno-omit-frame-pointer');
    f.push(protector ? '-fstack-protector-strong' : '-fno-stack-protector');
    return f;
  };

  const perform = async (mode: 'run' | 'asm') => {
    setRunning(mode);
    setRes(null);
    const out = mode === 'run' ? await runCompiled(code, { lang: 'c', opt, flags: flags() }) : await compiledAssembly(code, { lang: 'c', opt, flags: flags().filter((f) => !f.startsWith('-fsanitize')) });
    setRes(out);
    setRunning(null);
  };

  const request = (mode: 'run' | 'asm') => {
    if (running) return;
    if (allowed) void perform(mode);
    else setPending(mode);
  };

  return (
    <div className="space-y-3">
      <Segmented
        size="sm"
        value={example}
        onChange={(k) => {
          setExample(k);
          setCode(C_EXAMPLES[k].code);
          setAsan(C_EXAMPLES[k].flags.asan);
          setUbsan(C_EXAMPLES[k].flags.ubsan);
          setProtector(C_EXAMPLES[k].flags.protector);
          setRes(null);
        }}
        options={Object.entries(C_EXAMPLES).map(([k, v]) => ({ value: k, label: v.label }))}
      />
      <CodeEditor value={code} onChange={setCode} onRun={() => request('run')} language="c" minHeight={props.compact ? '200px' : '300px'} maxHeight="520px" />
      <div className="grid gap-x-6 gap-y-2 sm:grid-cols-3">
        <Toggle checked={asan} onChange={setAsan} label="AddressSanitizer" description="Catches out-of-bounds and use-after-free at runtime." />
        <Toggle checked={ubsan} onChange={setUbsan} label="UndefinedBehaviorSanitizer" description="Catches signed overflow and other undefined behaviour." />
        <Toggle checked={protector} onChange={setProtector} label="Stack protector" description="Adds a canary that detects stack smashing on return." />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" onClick={() => request('run')} disabled={running !== null}>
          <Play className="h-4 w-4" /> Compile & run
        </Button>
        <Button variant="secondary" onClick={() => request('asm')} disabled={running !== null}>
          <Binary className="h-4 w-4" /> Show assembly
        </Button>
        <Segmented size="sm" value={opt} onChange={setOpt} options={(['-O0', '-O1', '-O2', '-O3'] as OptLevel[]).map((o) => ({ value: o, label: o }))} />
      </div>
      {pending && (
        <CompilerConsentCard
          onAllow={() => {
            setSettings({ compilerExplorer: true });
            const m = pending;
            setPending(null);
            void perform(m);
          }}
          onCancel={() => setPending(null)}
        />
      )}
      <CompiledOutput res={res} running={running !== null} />
      <Note>
        Code is compiled and run by Compiler Explorer (godbolt.org) with GCC 15. These programs only misbehave inside their own process; nothing here is aimed at any other system. Real
        exploitation practice in CyberSecurify happens in simulated labs such as the stack visualiser.
      </Note>
    </div>
  );
}
