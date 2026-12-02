/**
 * A simulated Linux shell for the Linux lessons and CTF challenges. It runs entirely in the app on a
 * virtual filesystem: pipes, redirects, globs, ; and &&, variables, and the commands analysts and
 * pentesters use every day. Privilege rules are modelled (sudo rules, SUID binaries, `sh -p`), so
 * privilege escalation can be practised safely. Nothing here touches the real computer.
 */
import { md5Hex, sha256Hex } from '@/lib/sec/hash';
import { fromBase64, toBase64, toHex, utf8Bytes, utf8Text } from '@/lib/sec/encoding';
import { modeString, sizeOf, Vfs, type FileNode } from './vfs';

export interface SudoRule {
  user: string;
  /** Absolute paths of allowed binaries, or 'ALL'. */
  commands: string[];
  nopasswd: boolean;
}

export interface ShellConfig {
  vfs: Vfs;
  user: string;
  hostname: string;
  cwd?: string;
  sudoers?: SudoRule[];
  processes?: string[];
  listening?: string[];
  crontabs?: Record<string, string>;
  history?: string[];
}

export interface CommandResult {
  stdout: string;
  stderr: string;
  code: number;
}

const BIN_DIRS = ['/usr/local/bin', '/usr/bin', '/bin', '/usr/sbin', '/sbin'];
const DATE = 'Mon Dec  1 09:41:00 UTC 2026';

type Ctx = { stdin: string; euid: string; viaSudo: boolean };
type Builtin = (args: string[], ctx: Ctx) => CommandResult;

const ok = (stdout = ''): CommandResult => ({ stdout, stderr: '', code: 0 });
const err = (stderr: string, code = 1, stdout = ''): CommandResult => ({ stdout, stderr, code });

/** Split a command line into tokens, honouring quotes and escapes, and separating operators. */
export function tokenize(line: string): { tokens: string[]; quoted: boolean[] } {
  const tokens: string[] = [];
  const quoted: boolean[] = [];
  let cur = '';
  let inToken = false;
  let q = false;
  let i = 0;
  const push = () => {
    if (inToken) {
      tokens.push(cur);
      quoted.push(q);
    }
    cur = '';
    inToken = false;
    q = false;
  };
  while (i < line.length) {
    const c = line[i];
    if (c === "'") {
      const end = line.indexOf("'", i + 1);
      cur += line.slice(i + 1, end === -1 ? line.length : end);
      inToken = true;
      q = true;
      i = end === -1 ? line.length : end + 1;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      while (j < line.length && line[j] !== '"') {
        if (line[j] === '\\' && j + 1 < line.length) {
          cur += line[j + 1];
          j += 2;
        } else cur += line[j++];
      }
      inToken = true;
      q = true;
      i = j + 1;
      continue;
    }
    if (c === '\\' && i + 1 < line.length) {
      cur += line[i + 1];
      inToken = true;
      // An escaped character is literal: \; is an argument to find, not a command separator.
      q = true;
      i += 2;
      continue;
    }
    if (c === ' ' || c === '\t') {
      push();
      i++;
      continue;
    }
    const two = line.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '>>' || two === '2>') {
      push();
      if (two === '2>') {
        // 2>/dev/null or 2>&1: consume the target and keep a marker token.
        const m = line.slice(i).match(/^2>(&1|\s*\S+)/);
        tokens.push(m ? `2>${m[1].trim()}` : '2>');
        quoted.push(false);
        i += m ? m[0].length : 2;
        continue;
      }
      tokens.push(two);
      quoted.push(false);
      i += 2;
      continue;
    }
    if (c === '|' || c === ';' || c === '>' || c === '<') {
      push();
      tokens.push(c);
      quoted.push(false);
      i++;
      continue;
    }
    cur += c;
    inToken = true;
    i++;
  }
  push();
  return { tokens, quoted };
}

function globToRegex(glob: string): RegExp {
  const re = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${re}$`);
}

export class Shell {
  vfs: Vfs;
  hostname: string;
  cwd: string;
  /** Login user; `stack` holds the users of nested shells (e.g. a root shell from sudo). */
  user: string;
  stack: string[] = [];
  env: Record<string, string>;
  history: string[];
  sudoers: SudoRule[];
  processes: string[];
  listening: string[];
  crontabs: Record<string, string>;
  /** Every stdout produced, so objectives can look for flags the learner has revealed. */
  transcript: string[] = [];
  private builtins: Record<string, Builtin>;

  constructor(cfg: ShellConfig) {
    this.vfs = cfg.vfs;
    this.hostname = cfg.hostname;
    this.user = cfg.user;
    const home = cfg.vfs.user(cfg.user)?.home ?? '/';
    this.cwd = cfg.cwd ?? home;
    this.env = { HOME: home, USER: cfg.user, SHELL: '/bin/bash', PATH: '/usr/local/bin:/usr/bin:/bin', HOSTNAME: cfg.hostname };
    this.history = [...(cfg.history ?? [])];
    this.sudoers = cfg.sudoers ?? [];
    this.processes = cfg.processes ?? [];
    this.listening = cfg.listening ?? [];
    this.crontabs = cfg.crontabs ?? {};
    this.builtins = this.makeBuiltins();
  }

  /** The user commands run as right now (the innermost shell). */
  get euid(): string {
    return this.stack.length ? this.stack[this.stack.length - 1] : this.user;
  }

  get prompt(): string {
    const u = this.euid;
    const home = this.vfs.user(u)?.home ?? '/';
    const dir = this.cwd === home ? '~' : this.cwd.startsWith(`${home}/`) ? `~${this.cwd.slice(home.length)}` : this.cwd;
    return `${u}@${this.hostname}:${dir}${u === 'root' ? '#' : '$'}`;
  }

  private abs(p: string) {
    return Vfs.normalize(p, this.cwd, this.vfs.user(this.euid)?.home ?? '/');
  }

  /** Resolve a path for reading, with Unix-style errors. */
  private readFile(path: string, euid: string, cmd: string): { node?: FileNode; error?: string } {
    const abs = this.abs(path);
    const node = this.vfs.get(abs);
    if (!node) return { error: `${cmd}: ${path}: No such file or directory` };
    if (!this.vfs.canReach(abs, euid)) return { error: `${cmd}: ${path}: Permission denied` };
    if (node.type === 'dir') return { error: `${cmd}: ${path}: Is a directory` };
    if (!this.vfs.can(node, euid, 'r')) return { error: `${cmd}: ${path}: Permission denied` };
    return { node };
  }

  private writeFile(path: string, content: string, append: boolean, euid: string): string | null {
    const abs = this.abs(path);
    if (abs === '/dev/null') return null;
    const existing = this.vfs.get(abs);
    if (existing) {
      if (existing.type === 'dir') return `bash: ${path}: Is a directory`;
      if (!this.vfs.can(existing, euid, 'w')) return `bash: ${path}: Permission denied`;
      existing.content = append ? existing.content + content : content;
      existing.mtime = 'Dec  1 09:41';
      return null;
    }
    const { dir, name } = this.vfs.parentOf(abs);
    if (!dir || dir.type !== 'dir') return `bash: ${path}: No such file or directory`;
    if (!this.vfs.can(dir, euid, 'w') || !this.vfs.can(dir, euid, 'x')) return `bash: ${path}: Permission denied`;
    const u = this.vfs.user(euid);
    dir.children.set(name, { type: 'file', name, mode: 0o644, owner: euid, group: u?.groups[0] ?? euid, mtime: 'Dec  1 09:41', content, children: new Map() });
    return null;
  }

  /** Which binary would a command name run? (For SUID and sudo checks.) */
  binaryPath(name: string): string | null {
    if (name.startsWith('/') || name.startsWith('./')) return this.abs(name);
    for (const d of BIN_DIRS) if (this.vfs.get(`${d}/${name}`)) return `${d}/${name}`;
    return null;
  }

  private expandGlobs(tokens: string[], quoted: boolean[]): string[] {
    const out: string[] = [];
    tokens.forEach((t, i) => {
      if (quoted[i] || !/[*?]/.test(t)) {
        out.push(t);
        return;
      }
      const slash = t.lastIndexOf('/');
      const dirPart = slash >= 0 ? t.slice(0, slash) || '/' : '.';
      const pattern = globToRegex(slash >= 0 ? t.slice(slash + 1) : t);
      const dir = this.vfs.get(this.abs(dirPart));
      if (!dir || dir.type !== 'dir') {
        out.push(t);
        return;
      }
      const matches = [...dir.children.keys()].filter((n) => pattern.test(n) && !n.startsWith('.')).sort();
      if (!matches.length) out.push(t);
      else for (const m of matches) out.push(slash >= 0 ? `${t.slice(0, slash)}/${m}`.replace(/^\/\//, '/') : m);
    });
    return out;
  }

  private expandVars(s: string): string {
    return s.replace(/\$\{(\w+)\}|\$(\w+)/g, (_, a: string, b: string) => {
      const k = a ?? b;
      if (k === 'PWD') return this.cwd;
      if (k === 'USER') return this.euid;
      return this.env[k] ?? '';
    });
  }

  /** Run one full command line and return what the terminal shows. */
  run(line: string): CommandResult {
    const trimmed = line.trim();
    if (!trimmed) return ok();
    this.history.push(trimmed);
    const res = this.runLine(trimmed, this.euid);
    if (res.stdout) this.transcript.push(res.stdout);
    return res;
  }

  /** Run a command line as a given user (cron jobs run as their owner). */
  runLine(trimmed: string, euid: string): CommandResult {
    const { tokens: raw, quoted } = tokenize(trimmed);
    const tokens = raw.map((t, i) => (quoted[i] && trimmed.includes(`'${t}'`) ? t : this.expandVars(t)));
    // Split into chains by ; && ||
    const out: string[] = [];
    const errs: string[] = [];
    let code = 0;
    let i = 0;
    let op = ';';
    while (i < tokens.length) {
      let j = i;
      while (j < tokens.length && !(['&&', '||', ';'].includes(tokens[j]) && !quoted[j])) j++;
      const segment = tokens.slice(i, j);
      const segQuoted = quoted.slice(i, j);
      const shouldRun = op === ';' || (op === '&&' && code === 0) || (op === '||' && code !== 0);
      if (shouldRun && segment.length) {
        const r = this.runPipeline(segment, segQuoted, euid);
        if (r.stdout) out.push(r.stdout);
        if (r.stderr) errs.push(r.stderr);
        code = r.code;
      }
      op = tokens[j] ?? ';';
      i = j + 1;
    }
    return { stdout: out.join(''), stderr: errs.join(''), code };
  }

  private runPipeline(tokens: string[], quoted: boolean[], euid: string): CommandResult {
    const parts: { args: string[]; quoted: boolean[] }[] = [{ args: [], quoted: [] }];
    tokens.forEach((t, i) => {
      if (t === '|' && !quoted[i]) parts.push({ args: [], quoted: [] });
      else {
        parts[parts.length - 1].args.push(t);
        parts[parts.length - 1].quoted.push(quoted[i]);
      }
    });
    let stdin = '';
    let stderr = '';
    let last: CommandResult = ok();
    for (const p of parts) {
      // Redirections
      let outFile: { path: string; append: boolean } | null = null;
      let silenceErr = false;
      let mergeErr = false;
      const args: string[] = [];
      const argQuoted: boolean[] = [];
      for (let k = 0; k < p.args.length; k++) {
        const t = p.args[k];
        if ((t === '>' || t === '>>') && !p.quoted[k]) {
          outFile = { path: p.args[k + 1] ?? '', append: t === '>>' };
          k++;
        } else if (t === '<' && !p.quoted[k]) {
          const r = this.readFile(p.args[k + 1] ?? '', euid, 'bash');
          if (r.error) return err(`${r.error}\n`);
          stdin = r.node!.content;
          k++;
        } else if (t.startsWith('2>') && !p.quoted[k]) {
          if (t === '2>&1') mergeErr = true;
          else silenceErr = true;
        } else {
          args.push(t);
          argQuoted.push(p.quoted[k]);
        }
      }
      const expanded = this.expandGlobs(args, argQuoted);
      last = this.exec(expanded, stdin, euid, false);
      if (mergeErr) last = { stdout: last.stdout + last.stderr, stderr: '', code: last.code };
      if (!silenceErr) stderr += last.stderr;
      if (outFile) {
        const e = this.writeFile(outFile.path, last.stdout, outFile.append, euid);
        if (e) return err(`${stderr}${e}\n`);
        last = { ...last, stdout: '' };
      }
      stdin = last.stdout;
    }
    return { stdout: last.stdout, stderr, code: last.code };
  }

  /** Execute a single command with arguments as a given user. */
  exec(args: string[], stdin: string, euid: string, viaSudo: boolean): CommandResult {
    if (!args.length) return ok();
    let [cmd, ...rest] = args;
    const path = this.binaryPath(cmd);
    const base = cmd.split('/').pop()!;
    if (path && (cmd.startsWith('/') || cmd.startsWith('./'))) {
      const node = this.vfs.get(path);
      if (!node) return err(`bash: ${cmd}: No such file or directory\n`, 127);
      if (node.type === 'file' && !this.vfs.can(node, euid, 'x')) return err(`bash: ${cmd}: Permission denied\n`, 126);
      if (node.type === 'file' && node.content.startsWith('#!')) return this.runScript(node, euid);
    }
    cmd = base;
    const fn = this.builtins[cmd];
    if (!fn) return err(`${cmd}: command not found\n`, 127);
    // A SUID-root binary runs with root's privileges, whoever starts it.
    let effective = euid;
    const binNode = path ? this.vfs.get(path) : null;
    if (binNode && binNode.mode & 0o4000 && binNode.owner === 'root') effective = 'root';
    return fn(rest, { stdin, euid: effective, viaSudo });
  }

  /** Run a shell script file line by line (used by cron-style scenarios). */
  private runScript(node: FileNode, euid: string): CommandResult {
    let stdout = '';
    let stderr = '';
    for (const line of node.content.split('\n').slice(1)) {
      const l = line.trim();
      if (!l || l.startsWith('#')) continue;
      const r = this.runLine(l, euid);
      stdout += r.stdout;
      stderr += r.stderr;
    }
    return { stdout, stderr, code: 0 };
  }

  /** Simulate cron running every root job once (scenarios with writable cron scripts). */
  tickCron(): string[] {
    const ran: string[] = [];
    const tab = this.vfs.get('/etc/crontab')?.content ?? '';
    for (const line of tab.split('\n')) {
      const m = line.match(/^\s*([*\d/,-]+\s+){5}(\w+)\s+(\/\S+)/);
      if (!m) continue;
      const node = this.vfs.get(m[3]);
      if (node && node.content.startsWith('#!')) {
        this.runScript(node, m[2]);
        ran.push(`${m[2]}: ${m[3]}`);
      }
    }
    return ran;
  }

  private enterShell(user: string): CommandResult {
    this.stack.push(user);
    return ok();
  }

  complete(partial: string): string[] {
    const tokens = partial.split(/\s+/);
    const last = tokens[tokens.length - 1] ?? '';
    if (tokens.length === 1) return Object.keys(this.builtins).filter((c) => c.startsWith(last)).sort();
    const slash = last.lastIndexOf('/');
    const dirPart = slash >= 0 ? last.slice(0, slash + 1) : '';
    const dir = this.vfs.get(this.abs(dirPart || '.'));
    if (!dir || dir.type !== 'dir' || !this.vfs.can(dir, this.euid, 'r')) return [];
    const prefix = last.slice(slash + 1);
    return [...dir.children.values()]
      .filter((n) => n.name.startsWith(prefix) && (prefix.startsWith('.') || !n.name.startsWith('.')))
      .map((n) => dirPart + n.name + (n.type === 'dir' ? '/' : ''))
      .sort();
  }

  private makeBuiltins(): Record<string, Builtin> {
    const self = this;
    const vfs = this.vfs;
    const flagsOf = (args: string[]) => {
      const flags = new Set<string>();
      const rest: string[] = [];
      for (const a of args) {
        if (/^-[A-Za-z]+$/.test(a)) for (const ch of a.slice(1)) flags.add(ch);
        else rest.push(a);
      }
      return { flags, rest };
    };
    const readAll = (files: string[], ctx: Ctx, cmd: string): { text: string; errors: string } => {
      if (!files.length) return { text: ctx.stdin, errors: '' };
      let text = '';
      let errors = '';
      for (const f of files) {
        const r = self.readFile(f, ctx.euid, cmd);
        if (r.error) errors += `${r.error}\n`;
        else text += r.node!.content;
      }
      return { text, errors };
    };
    const lines = (t: string) => {
      const ls = t.split('\n');
      if (ls[ls.length - 1] === '') ls.pop();
      return ls;
    };
    const join = (ls: string[]) => (ls.length ? `${ls.join('\n')}\n` : '');

    const ls: Builtin = (args, ctx) => {
      const { flags, rest } = flagsOf(args);
      const targets = rest.length ? [...rest] : ['.'];
      const all = flags.has('a');
      const long = flags.has('l');
      const outLines: string[] = [];
      let errors = '';
      // Like GNU ls, plain file arguments are listed together first (one line in short format).
      if (!long) {
        const fileArgs = targets.filter((t) => vfs.get(self.abs(t))?.type === 'file' && vfs.canReach(self.abs(t), ctx.euid));
        if (fileArgs.length) outLines.push(fileArgs.join('  '));
        targets.splice(0, targets.length, ...targets.filter((t) => !fileArgs.includes(t)));
      }
      for (const t of targets) {
        const abs = self.abs(t);
        const node = vfs.get(abs);
        if (!node) {
          errors += `ls: cannot access '${t}': No such file or directory\n`;
          continue;
        }
        if (!vfs.canReach(abs, ctx.euid)) {
          errors += `ls: cannot access '${t}': Permission denied\n`;
          continue;
        }
        if (node.type === 'dir' && !vfs.can(node, ctx.euid, 'r')) {
          errors += `ls: cannot open directory '${t}': Permission denied\n`;
          continue;
        }
        if (targets.length > 1 && node.type === 'dir') outLines.push(`${t}:`);
        const entries: FileNode[] = node.type === 'dir' ? [...node.children.values()].filter((n) => all || !n.name.startsWith('.')).sort((a, b) => a.name.replace(/^\./, '').localeCompare(b.name.replace(/^\./, ''))) : [node];
        if (long) {
          if (node.type === 'dir') outLines.push(`total ${entries.length * 4}`);
          if (node.type === 'dir' && all) {
            outLines.push(`${modeString(node)} 2 ${node.owner.padEnd(8)} ${node.group.padEnd(8)} ${String(4096).padStart(6)} ${node.mtime} .`);
            outLines.push(`drwxr-xr-x 2 root     root       4096 Nov 30 09:12 ..`);
          }
          for (const e of entries) outLines.push(`${modeString(e)} 1 ${e.owner.padEnd(8)} ${e.group.padEnd(8)} ${String(sizeOf(e)).padStart(6)} ${e.mtime} ${node.type === 'dir' ? e.name : t}`);
        } else {
          const names = entries.map((e) => (node.type === 'dir' ? e.name : t));
          if (node.type === 'dir' && all) names.unshift('.', '..');
          if (names.length) outLines.push(names.join('  '));
        }
      }
      return { stdout: join(outLines), stderr: errors, code: errors ? 2 : 0 };
    };

    const find: Builtin = (args, ctx) => {
      let i = 0;
      const roots: string[] = [];
      while (i < args.length && !args[i].startsWith('-')) roots.push(args[i++]);
      if (!roots.length) roots.push('.');
      const tests: ((n: FileNode, p: string) => boolean)[] = [];
      let exec: string[] | null = null;
      let maxDepth = Infinity;
      let quit = false;
      while (i < args.length) {
        const a = args[i];
        const v = args[i + 1];
        if (a === '-name' || a === '-iname') {
          const re = globToRegex(a === '-iname' ? v.toLowerCase() : v);
          tests.push((n) => re.test(a === '-iname' ? n.name.toLowerCase() : n.name));
          i += 2;
        } else if (a === '-type') {
          tests.push((n) => (v === 'd' ? n.type === 'dir' : n.type === 'file'));
          i += 2;
        } else if (a === '-user') {
          tests.push((n) => n.owner === v);
          i += 2;
        } else if (a === '-group') {
          tests.push((n) => n.group === v);
          i += 2;
        } else if (a === '-perm') {
          const spec = v === '-u=s' ? '-4000' : v === '-g=s' ? '-2000' : v === '/u=s' ? '/4000' : v;
          const mode = parseInt(spec.replace(/^[-/]/, ''), 8);
          if (spec.startsWith('-')) tests.push((n) => (n.mode & mode) === mode);
          else if (spec.startsWith('/')) tests.push((n) => (n.mode & mode) !== 0);
          else tests.push((n) => (n.mode & 0o7777) === mode);
          i += 2;
        } else if (a === '-writable') {
          tests.push((n) => vfs.can(n, ctx.euid, 'w'));
          i += 1;
        } else if (a === '-maxdepth') {
          maxDepth = Number(v);
          i += 2;
        } else if (a === '-exec') {
          const end = args.indexOf(';', i);
          exec = args.slice(i + 1, end === -1 ? args.length : end);
          i = end === -1 ? args.length : end + 1;
        } else if (a === '-quit') {
          quit = true;
          i += 1;
        } else if (a === '-print' || a === '-ls') {
          i += 1;
        } else return err(`find: unknown predicate '${a}'\n`);
      }
      const out: string[] = [];
      let errors = '';
      let stopped = false;
      const visit = (node: FileNode, path: string, depth: number) => {
        if (stopped) return;
        if (tests.every((t) => t(node, path))) {
          if (exec) {
            const cmdArgs = exec.map((x) => (x === '{}' ? path : x));
            const r = self.exec(cmdArgs, '', ctx.euid, ctx.viaSudo);
            if (r.stdout) out.push(r.stdout.replace(/\n$/, ''));
            if (r.stderr) errors += r.stderr;
          } else out.push(path);
          if (quit) {
            stopped = true;
            return;
          }
        }
        if (node.type === 'dir' && depth < maxDepth) {
          if (!vfs.can(node, ctx.euid, 'r') || !vfs.can(node, ctx.euid, 'x')) {
            errors += `find: '${path}': Permission denied\n`;
            return;
          }
          for (const child of [...node.children.values()].sort((a, b) => a.name.localeCompare(b.name))) visit(child, path === '/' ? `/${child.name}` : `${path}/${child.name}`, depth + 1);
        }
      };
      for (const r of roots) {
        const abs = self.abs(r);
        const node = vfs.get(abs);
        if (!node) errors += `find: '${r}': No such file or directory\n`;
        else visit(node, r === '.' ? '.' : r.replace(/\/$/, '') || '/', 0);
      }
      return { stdout: join(out), stderr: errors, code: errors ? 1 : 0 };
    };

    const grep: Builtin = (args, ctx) => {
      const { flags, rest } = flagsOf(args.filter((a) => a !== '-E' && a !== '--color=auto'));
      const [pattern, ...files] = rest;
      if (pattern === undefined) return err('Usage: grep [OPTION]... PATTERNS [FILE]...\n', 2);
      let re: RegExp;
      try {
        re = new RegExp(pattern.replace(/\\\|/g, '|'), flags.has('i') ? 'gi' : 'g');
      } catch {
        return err(`grep: Invalid regular expression\n`, 2);
      }
      const targets: { name: string; text: string }[] = [];
      let errors = '';
      if (!files.length) targets.push({ name: '(standard input)', text: ctx.stdin });
      for (const f of files) {
        const abs = self.abs(f);
        const node = vfs.get(abs);
        if (node?.type === 'dir' && flags.has('r')) {
          const walk = (n: FileNode, p: string) => {
            if (n.type === 'file') {
              if (vfs.can(n, ctx.euid, 'r')) targets.push({ name: p, text: n.content });
              else errors += `grep: ${p}: Permission denied\n`;
            } else if (vfs.can(n, ctx.euid, 'r')) for (const c of n.children.values()) walk(c, `${p.replace(/\/$/, '')}/${c.name}`);
            else errors += `grep: ${p}: Permission denied\n`;
          };
          walk(node, f);
          continue;
        }
        const r = self.readFile(f, ctx.euid, 'grep');
        if (r.error) errors += `${r.error}\n`;
        else targets.push({ name: f, text: r.node!.content });
      }
      const out: string[] = [];
      const multi = targets.length > 1 || flags.has('r');
      for (const t of targets) {
        let count = 0;
        lines(t.text).forEach((line, idx) => {
          re.lastIndex = 0;
          const hit = re.test(line);
          if (hit === flags.has('v')) return;
          count++;
          if (flags.has('c') || flags.has('l')) return;
          const prefix = `${multi && !flags.has('h') ? `${t.name}:` : ''}${flags.has('n') ? `${idx + 1}:` : ''}`;
          if (flags.has('o') && !flags.has('v')) {
            re.lastIndex = 0;
            for (const m of line.match(re) ?? []) out.push(prefix + m);
          } else out.push(prefix + line);
        });
        if (flags.has('c')) out.push(`${multi ? `${t.name}:` : ''}${count}`);
        if (flags.has('l') && count) out.push(t.name);
      }
      return { stdout: join(out), stderr: errors, code: out.length ? 0 : 1 };
    };

    const sortCmd: Builtin = (args, ctx) => {
      const opts = { n: false, r: false, u: false, k: 0 };
      const files: string[] = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '-k') opts.k = parseInt(args[++i], 10);
        else if (/^-k\d+/.test(a)) opts.k = parseInt(a.slice(2), 10);
        else if (a.startsWith('-')) {
          if (a.includes('n')) opts.n = true;
          if (a.includes('r')) opts.r = true;
          if (a.includes('u')) opts.u = true;
        } else files.push(a);
      }
      const { text, errors } = readAll(files, ctx, 'sort');
      let ls = lines(text);
      const keyOf = (l: string) => (opts.k ? (l.trim().split(/\s+/)[opts.k - 1] ?? '') : l);
      ls.sort((a, b) => (opts.n ? (parseFloat(keyOf(a)) || 0) - (parseFloat(keyOf(b)) || 0) : keyOf(a).localeCompare(keyOf(b))));
      if (opts.r) ls.reverse();
      if (opts.u) ls = ls.filter((l, i) => i === 0 || l !== ls[i - 1]);
      return { stdout: join(ls), stderr: errors, code: 0 };
    };

    const cut: Builtin = (args, ctx) => {
      let delim = '\t';
      let fields = '';
      const files: string[] = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '-d') delim = args[++i] ?? '\t';
        else if (a.startsWith('-d')) delim = a.slice(2);
        else if (a === '-f') fields = args[++i] ?? '';
        else if (a.startsWith('-f')) fields = a.slice(2);
        else files.push(a);
      }
      const want = (n: number, total: number) =>
        fields.split(',').some((spec) => {
          const [lo, hi] = spec.split('-');
          if (spec.includes('-')) return n >= (lo ? Number(lo) : 1) && n <= (hi ? Number(hi) : total);
          return n === Number(spec);
        });
      const { text, errors } = readAll(files, ctx, 'cut');
      const out = lines(text).map((l) => {
        const parts = l.split(delim);
        return parts.filter((_, i) => want(i + 1, parts.length)).join(delim);
      });
      return { stdout: join(out), stderr: errors, code: 0 };
    };

    const awk: Builtin = (args, ctx) => {
      let fs: RegExp | string = /\s+/;
      const rest: string[] = [];
      for (let i = 0; i < args.length; i++) {
        if (args[i] === '-F') fs = args[++i];
        else if (args[i].startsWith('-F')) fs = args[i].slice(2);
        else rest.push(args[i]);
      }
      const [prog, ...files] = rest;
      const m = prog?.match(/^\s*(?:(\$\d+|NR|NF)\s*(==|!=|>=|<=|>|<|~)\s*("?[^"{]*"?|\/[^/]*\/)\s*)?\{\s*print\s*([^}]*)\}\s*$/);
      if (!m) return err('awk: this simulator supports programs like \'{print $1}\' and \'$3 > 5 {print $1, $2}\'\n', 2);
      const { text, errors } = readAll(files, ctx, 'awk');
      const out: string[] = [];
      lines(text).forEach((line, idx) => {
        const f = typeof fs === 'string' ? line.split(fs) : line.trim().split(fs);
        const val = (ref: string) => (ref === 'NR' ? String(idx + 1) : ref === 'NF' ? String(f.length) : ref === '$0' ? line : (f[Number(ref.slice(1)) - 1] ?? ''));
        if (m[1]) {
          const left = val(m[1]);
          const rhs = m[3].replace(/^"|"$/g, '');
          const num = (x: string) => parseFloat(x);
          const okCond =
            m[2] === '~'
              ? new RegExp(rhs.replace(/^\/|\/$/g, '')).test(left)
              : m[2] === '=='
                ? left === rhs
                : m[2] === '!='
                  ? left !== rhs
                  : m[2] === '>'
                    ? num(left) > num(rhs)
                    : m[2] === '<'
                      ? num(left) < num(rhs)
                      : m[2] === '>='
                        ? num(left) >= num(rhs)
                        : num(left) <= num(rhs);
          if (!okCond) return;
        }
        const items = m[4].trim() ? m[4].split(',').map((s) => s.trim()) : ['$0'];
        out.push(items.map((it) => (it.startsWith('"') ? it.replace(/^"|"$/g, '') : val(it))).join(' '));
      });
      return { stdout: join(out), stderr: errors, code: 0 };
    };

    const headTail =
      (which: 'head' | 'tail'): Builtin =>
      (args, ctx) => {
        let n = 10;
        const files: string[] = [];
        for (let i = 0; i < args.length; i++) {
          const a = args[i];
          if (a === '-n') n = parseInt(args[++i], 10);
          else if (/^-\d+$/.test(a)) n = parseInt(a.slice(1), 10);
          else if (/^-n\d+$/.test(a)) n = parseInt(a.slice(2), 10);
          else files.push(a);
        }
        const { text, errors } = readAll(files, ctx, which);
        const ls = lines(text);
        return { stdout: join(which === 'head' ? ls.slice(0, n) : ls.slice(Math.max(0, ls.length - n))), stderr: errors, code: errors ? 1 : 0 };
      };

    const sudo: Builtin = (args, ctx) => {
      // sudo is SUID root, but it decides by who is really asking: the shell's user.
      const u = self.euid;
      const rules = self.sudoers.filter((r) => r.user === u);
      if (args[0] === '-l') {
        if (!rules.length) return err(`Sorry, user ${u} may not run sudo on ${self.hostname}.\n`);
        const body = rules.map((r) => `    (root) ${r.nopasswd ? 'NOPASSWD: ' : ''}${r.commands.join(', ')}`).join('\n');
        return ok(`Matching Defaults entries for ${u} on ${self.hostname}:\n    env_reset, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\nUser ${u} may run the following commands on ${self.hostname}:\n${body}\n`);
      }
      if (!args.length) return err('usage: sudo -l | sudo command\n');
      if (u === 'root') return self.exec(args, ctx.stdin, 'root', true);
      if (!rules.length) return err(`${u} is not in the sudoers file.  This incident will be reported.\n`);
      const bin = self.binaryPath(args[0]) ?? args[0];
      const rule = rules.find((r) => r.commands.includes('ALL') || r.commands.includes(bin));
      if (!rule) return err(`Sorry, user ${u} is not allowed to execute '${[bin, ...args.slice(1)].join(' ')}' as root on ${self.hostname}.\n`);
      if (!rule.nopasswd) return err(`[sudo] password for ${u}: \nsudo: a password is required (this simulator only allows NOPASSWD rules)\n`);
      return self.exec(args, ctx.stdin, 'root', true);
    };

    const shellCmd: Builtin = (args, ctx) => {
      // bash drops SUID privileges unless started with -p; sudo gives a real root shell.
      const privileged = ctx.viaSudo || args.includes('-p') ? ctx.euid : self.euid;
      const c = args.indexOf('-c');
      if (c >= 0) {
        const { tokens, quoted } = tokenize(args[c + 1] ?? '');
        return self.exec(self.expandGlobs(tokens, quoted), ctx.stdin, privileged, ctx.viaSudo);
      }
      return self.enterShell(privileged);
    };

    const commands: Record<string, Builtin> = {
      help: () =>
        ok(
          'This is a simulated Linux shell. Try: ls -la, cd, pwd, cat, less, head, tail, grep, find, sort, uniq, cut, awk, sed, wc, file, strings, base64, xxd, sha256sum, md5sum, chmod, id, whoami, sudo -l, ps aux, ss -tlnp, crontab -l, history, echo, touch, mkdir, cp, mv, rm, clear, exit.\n',
        ),
      pwd: () => ok(`${self.cwd}\n`),
      whoami: (_a, ctx) => ok(`${ctx.euid}\n`),
      id: (_a, ctx) => {
        const u = vfs.user(ctx.euid);
        const real = vfs.user(self.euid);
        if (!u) return ok('uid=0(root) gid=0(root) groups=0(root)\n');
        const GIDS: Record<string, number> = { root: 0, adm: 4, sudo: 27, 'www-data': 33, docker: 999, developers: 1050 };
        const groups = u.groups.map((g, i) => `${i === 0 ? u.gid : (GIDS[g] ?? 1100 + i)}(${g})`).join(',');
        const euidPart = ctx.euid !== self.euid && real ? `uid=${real.uid}(${real.name}) gid=${real.gid}(${real.groups[0]}) euid=${u.uid}(${u.name})` : `uid=${u.uid}(${u.name}) gid=${u.gid}(${u.groups[0]})`;
        return ok(`${euidPart} groups=${groups}\n`);
      },
      groups: (_a, ctx) => ok(`${vfs.user(ctx.euid)?.groups.join(' ') ?? 'root'}\n`),
      hostname: () => ok(`${self.hostname}\n`),
      uname: (a) => ok(a.includes('-a') ? `Linux ${self.hostname} 6.8.0-49-generic #49-Ubuntu SMP x86_64 GNU/Linux\n` : 'Linux\n'),
      date: () => ok(`${DATE}\n`),
      echo: (a) => {
        const n = a[0] === '-n';
        const e = a[0] === '-e';
        const text = (n || e ? a.slice(1) : a).join(' ');
        return ok(n ? text : `${e ? text.replace(/\\n/g, '\n').replace(/\\t/g, '\t') : text}\n`);
      },
      cd: (a, ctx) => {
        const target = a[0] ?? vfs.user(ctx.euid)?.home ?? '/';
        const abs = self.abs(target === '-' ? self.env.OLDPWD ?? self.cwd : target);
        const node = vfs.get(abs);
        if (!node) return err(`bash: cd: ${target}: No such file or directory\n`);
        if (node.type !== 'dir') return err(`bash: cd: ${target}: Not a directory\n`);
        if (!vfs.canReach(abs, ctx.euid) || !vfs.can(node, ctx.euid, 'x')) return err(`bash: cd: ${target}: Permission denied\n`);
        self.env.OLDPWD = self.cwd;
        self.cwd = abs;
        return ok();
      },
      ls,
      cat: (a, ctx) => {
        const { text, errors } = readAll(a.filter((x) => x !== '-'), ctx, 'cat');
        return { stdout: text, stderr: errors, code: errors ? 1 : 0 };
      },
      less: (a, ctx) => commands.cat(a, ctx),
      more: (a, ctx) => commands.cat(a, ctx),
      head: headTail('head'),
      tail: headTail('tail'),
      grep,
      egrep: (a, ctx) => grep(a, ctx),
      find,
      sort: sortCmd,
      uniq: (a, ctx) => {
        const { flags, rest } = flagsOf(a);
        const { text, errors } = readAll(rest, ctx, 'uniq');
        const groups: { line: string; n: number }[] = [];
        for (const l of lines(text)) {
          const g = groups[groups.length - 1];
          if (g && g.line === l) g.n++;
          else groups.push({ line: l, n: 1 });
        }
        return { stdout: join(groups.map((g) => (flags.has('c') ? `${String(g.n).padStart(7)} ${g.line}` : g.line))), stderr: errors, code: 0 };
      },
      wc: (a, ctx) => {
        const { flags, rest } = flagsOf(a);
        const { text, errors } = readAll(rest, ctx, 'wc');
        const l = (text.match(/\n/g) ?? []).length;
        const w = text.split(/\s+/).filter(Boolean).length;
        const c = utf8Bytes(text).length;
        const parts = flags.size ? [flags.has('l') ? l : null, flags.has('w') ? w : null, flags.has('c') ? c : null].filter((x) => x !== null) : [l, w, c];
        return { stdout: `${parts.join(' ')}${rest.length === 1 ? ` ${rest[0]}` : ''}\n`, stderr: errors, code: 0 };
      },
      cut,
      awk,
      sed: (a, ctx) => {
        const expr = a.find((x) => x.startsWith('s'));
        const m = expr?.match(/^s(.)(.*?)\1(.*?)\1(g?)$/);
        if (!m) return err("sed: this simulator supports substitutions like 's/old/new/g'\n");
        const files = a.filter((x) => x !== expr && x !== '-e');
        const { text, errors } = readAll(files, ctx, 'sed');
        const re = new RegExp(m[2], m[4] ? 'g' : '');
        return { stdout: join(lines(text).map((l) => l.replace(re, m[3]))), stderr: errors, code: 0 };
      },
      tr: (a, ctx) => {
        if (a[0] === '-d') return ok(ctx.stdin.split('').filter((ch) => !a[1]?.includes(ch)).join(''));
        const expand = (s: string) => s.replace(/(\w)-(\w)/g, (_, x: string, y: string) => Array.from({ length: y.charCodeAt(0) - x.charCodeAt(0) + 1 }, (_v, i) => String.fromCharCode(x.charCodeAt(0) + i)).join(''));
        const from = expand(a[0] ?? '');
        const to = expand(a[1] ?? '');
        return ok(ctx.stdin.split('').map((ch) => (from.includes(ch) ? (to[from.indexOf(ch)] ?? to[to.length - 1] ?? ch) : ch)).join(''));
      },
      rev: (a, ctx) => {
        const { text } = readAll(a, ctx, 'rev');
        return ok(join(lines(text).map((l) => [...l].reverse().join(''))));
      },
      base64: (a, ctx) => {
        const decode = a.includes('-d') || a.includes('--decode');
        const { text, errors } = readAll(a.filter((x) => !x.startsWith('-')), ctx, 'base64');
        if (errors) return err(errors);
        if (decode) {
          try {
            return ok(utf8Text(fromBase64(text)));
          } catch {
            return err('base64: invalid input\n');
          }
        }
        const b64 = toBase64(utf8Bytes(text));
        return ok(`${b64.match(/.{1,76}/g)?.join('\n') ?? ''}\n`);
      },
      xxd: (a, ctx) => {
        const plain = a.includes('-p');
        const { text, errors } = readAll(a.filter((x) => !x.startsWith('-')), ctx, 'xxd');
        if (errors) return err(errors);
        const bytes = utf8Bytes(text);
        if (plain) return ok(`${toHex(bytes).match(/.{1,60}/g)?.join('\n') ?? ''}\n`);
        const out: string[] = [];
        for (let i = 0; i < bytes.length; i += 16) {
          const chunk = bytes.subarray(i, i + 16);
          const hex = toHex(chunk).match(/.{1,4}/g)?.join(' ') ?? '';
          const asc = Array.from(chunk, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
          out.push(`${i.toString(16).padStart(8, '0')}: ${hex.padEnd(39)}  ${asc}`);
        }
        return ok(join(out));
      },
      strings: (a, ctx) => {
        const { text, errors } = readAll(a.filter((x) => !x.startsWith('-')), ctx, 'strings');
        return { stdout: join(text.match(/[\x20-\x7e]{4,}/g) ?? []), stderr: errors, code: 0 };
      },
      file: (a, ctx) => {
        const out: string[] = [];
        for (const f of a) {
          const abs = self.abs(f);
          const node = vfs.get(abs);
          if (!node) out.push(`${f}: cannot open \`${f}' (No such file or directory)`);
          else if (node.type === 'dir') out.push(`${f}: directory`);
          else if (!vfs.can(node, ctx.euid, 'r')) out.push(`${f}: regular file, no read permission`);
          else if (node.content.startsWith('\x7fELF')) out.push(`${f}: ELF 64-bit LSB pie executable, x86-64, dynamically linked`);
          else if (node.content.startsWith('#!/bin/bash') || node.content.startsWith('#!/bin/sh')) out.push(`${f}: Bourne-Again shell script, ASCII text executable`);
          else if (node.content.startsWith('#!/usr/bin/env python') || node.content.startsWith('#!/usr/bin/python')) out.push(`${f}: Python script, ASCII text executable`);
          else if (node.content.startsWith('\x89PNG')) out.push(`${f}: PNG image data`);
          else if (node.content.startsWith('PK')) out.push(`${f}: Zip archive data`);
          else if (/^[A-Za-z0-9+/=\s]+$/.test(node.content) && node.content.length > 16) out.push(`${f}: ASCII text (looks like Base64)`);
          else if (!node.content) out.push(`${f}: empty`);
          else out.push(`${f}: ASCII text`);
        }
        return ok(join(out));
      },
      sha256sum: (a, ctx) => {
        const out: string[] = [];
        let errors = '';
        for (const f of a.length ? a : ['-']) {
          if (f === '-') out.push(`${sha256Hex(ctx.stdin)}  -`);
          else {
            const r = self.readFile(f, ctx.euid, 'sha256sum');
            if (r.error) errors += `${r.error}\n`;
            else out.push(`${sha256Hex(r.node!.content)}  ${f}`);
          }
        }
        return { stdout: join(out), stderr: errors, code: errors ? 1 : 0 };
      },
      md5sum: (a, ctx) => {
        const out: string[] = [];
        let errors = '';
        for (const f of a.length ? a : ['-']) {
          if (f === '-') out.push(`${md5Hex(ctx.stdin)}  -`);
          else {
            const r = self.readFile(f, ctx.euid, 'md5sum');
            if (r.error) errors += `${r.error}\n`;
            else out.push(`${md5Hex(r.node!.content)}  ${f}`);
          }
        }
        return { stdout: join(out), stderr: errors, code: errors ? 1 : 0 };
      },
      chmod: (a, ctx) => {
        const recursive = a[0] === '-R';
        const [spec, ...files] = recursive ? a.slice(1) : a;
        let errors = '';
        for (const f of files) {
          const abs = self.abs(f);
          const node = vfs.get(abs);
          if (!node) {
            errors += `chmod: cannot access '${f}': No such file or directory\n`;
            continue;
          }
          if (ctx.euid !== 'root' && node.owner !== ctx.euid) {
            errors += `chmod: changing permissions of '${f}': Operation not permitted\n`;
            continue;
          }
          if (/^[0-7]{3,4}$/.test(spec)) node.mode = parseInt(spec, 8);
          else {
            const m = spec.match(/^([ugoa]*)([+-=])([rwxst]+)$/);
            if (!m) {
              errors += `chmod: invalid mode: '${spec}'\n`;
              continue;
            }
            const who = m[1] || 'a';
            let bits = 0;
            for (const p of m[3]) {
              if (p === 's') bits |= (who.includes('u') || who === 'a' ? 0o4000 : 0) | (who.includes('g') ? 0o2000 : 0);
              else if (p === 't') bits |= 0o1000;
              else {
                const v = p === 'r' ? 4 : p === 'w' ? 2 : 1;
                if (who.includes('u') || who.includes('a')) bits |= v << 6;
                if (who.includes('g') || who.includes('a')) bits |= v << 3;
                if (who.includes('o') || who.includes('a')) bits |= v;
              }
            }
            node.mode = m[2] === '+' ? node.mode | bits : m[2] === '-' ? node.mode & ~bits : (node.mode & ~0o777) | bits;
          }
        }
        return { stdout: '', stderr: errors, code: errors ? 1 : 0 };
      },
      chown: (a, ctx) => (ctx.euid === 'root' ? ok() : err(`chown: changing ownership of '${a[1] ?? ''}': Operation not permitted\n`)),
      touch: (a, ctx) => {
        let errors = '';
        for (const f of a) {
          const abs = self.abs(f);
          const node = vfs.get(abs);
          if (node) node.mtime = 'Dec  1 09:41';
          else {
            const e = self.writeFile(f, '', false, ctx.euid);
            if (e) errors += `${e.replace('bash:', 'touch: cannot touch')}\n`;
          }
        }
        return { stdout: '', stderr: errors, code: errors ? 1 : 0 };
      },
      mkdir: (a, ctx) => {
        let errors = '';
        for (const f of a.filter((x) => x !== '-p')) {
          const abs = self.abs(f);
          if (vfs.get(abs)) {
            if (!a.includes('-p')) errors += `mkdir: cannot create directory '${f}': File exists\n`;
            continue;
          }
          const { dir, name } = vfs.parentOf(abs);
          if (!dir || !vfs.can(dir, ctx.euid, 'w')) {
            errors += `mkdir: cannot create directory '${f}': Permission denied\n`;
            continue;
          }
          const u = vfs.user(ctx.euid);
          dir.children.set(name, { type: 'dir', name, mode: 0o755, owner: ctx.euid, group: u?.groups[0] ?? ctx.euid, mtime: 'Dec  1 09:41', content: '', children: new Map() });
        }
        return { stdout: '', stderr: errors, code: errors ? 1 : 0 };
      },
      rm: (a, ctx) => {
        let errors = '';
        for (const f of a.filter((x) => !x.startsWith('-'))) {
          const abs = self.abs(f);
          const node = vfs.get(abs);
          const { dir, name } = vfs.parentOf(abs);
          if (!node || !dir) errors += `rm: cannot remove '${f}': No such file or directory\n`;
          else if (node.type === 'dir' && !a.some((x) => x.includes('r'))) errors += `rm: cannot remove '${f}': Is a directory\n`;
          else if (!vfs.can(dir, ctx.euid, 'w')) errors += `rm: cannot remove '${f}': Permission denied\n`;
          else dir.children.delete(name);
        }
        return { stdout: '', stderr: errors, code: errors ? 1 : 0 };
      },
      cp: (a, ctx) => {
        const [src, dst] = a.filter((x) => !x.startsWith('-'));
        const r = self.readFile(src ?? '', ctx.euid, 'cp');
        if (r.error) return err(`${r.error}\n`);
        const dstNode = vfs.get(self.abs(dst ?? ''));
        const target = dstNode?.type === 'dir' ? `${dst}/${r.node!.name}` : dst;
        const e = self.writeFile(target ?? '', r.node!.content, false, ctx.euid);
        return e ? err(`${e.replace('bash:', 'cp:')}\n`) : ok();
      },
      mv: (a, ctx) => {
        const [src, dst] = a;
        const cpRes = commands.cp([src, dst], ctx);
        if (cpRes.code) return cpRes;
        return commands.rm([src], ctx);
      },
      history: () => ok(join(self.history.map((h, i) => `${String(i + 1).padStart(5)}  ${h}`))),
      env: () => ok(join(Object.entries(self.env).map(([k, v]) => `${k}=${v}`))),
      export: (a) => {
        for (const x of a) {
          const [k, ...v] = x.split('=');
          if (k) self.env[k] = v.join('=');
        }
        return ok();
      },
      which: (a) => ok(join(a.map((x) => self.binaryPath(x) ?? '').filter(Boolean))),
      ps: () => ok(join(['USER         PID %CPU %MEM COMMAND', ...self.processes])),
      ss: () => ok(join(['State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process', ...self.listening])),
      netstat: (_a, ctx) => commands.ss([], ctx),
      crontab: (a, ctx) => {
        if (!a.includes('-l')) return err('crontab: this simulator only supports crontab -l\n');
        const tab = self.crontabs[ctx.euid];
        return tab ? ok(tab) : err(`no crontab for ${ctx.euid}\n`);
      },
      ip: () => ok('1: lo: <LOOPBACK,UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet 10.10.4.20/24 brd 10.10.4.255 scope global eth0\n'),
      ifconfig: (_a, ctx) => commands.ip([], ctx),
      sudo,
      sh: shellCmd,
      bash: shellCmd,
      clear: () => ok('\u001bc'),
      exit: () => {
        if (self.stack.length) {
          self.stack.pop();
          return ok();
        }
        return ok('logout (the session stays open in this simulator)\n');
      },
      sleep: (a) => {
        // Waiting a minute or more lets cron run (scenarios with scheduled jobs).
        if (Number(a[0]) >= 60) self.tickCron();
        return ok();
      },
      man: (a) => ok(`${a[0] ?? 'man'}: manual pages aren’t installed in this simulator. Try "help", or the command with --help in a real shell.\n`),
    };
    return commands;
  }
}

export type { FileNode } from './vfs';
