/**
 * A small in-memory Unix filesystem with users, groups and permission bits, for the simulated shell.
 * It models what the lessons need (rwx, SUID/SGID/sticky, ownership, hidden files), not a real kernel.
 */

export interface User {
  name: string;
  uid: number;
  gid: number;
  home: string;
  shell: string;
  groups: string[];
}

export interface FileNode {
  type: 'file' | 'dir';
  name: string;
  mode: number;
  owner: string;
  group: string;
  mtime: string;
  content: string;
  children: Map<string, FileNode>;
}

export function makeNode(type: FileNode['type'], name: string, mode: number, owner: string, group: string, content = '', mtime = 'Nov 30 09:12'): FileNode {
  return { type, name, mode, owner, group, mtime, content, children: new Map() };
}

export class Vfs {
  root: FileNode;
  users: Map<string, User>;

  constructor(users: User[]) {
    this.root = makeNode('dir', '/', 0o755, 'root', 'root');
    this.users = new Map(users.map((u) => [u.name, u]));
  }

  static normalize(path: string, cwd: string, home: string): string {
    let p = path;
    if (p === '~' || p.startsWith('~/')) p = home + p.slice(1);
    if (!p.startsWith('/')) p = `${cwd.replace(/\/$/, '')}/${p}`;
    const out: string[] = [];
    for (const part of p.split('/')) {
      if (!part || part === '.') continue;
      if (part === '..') out.pop();
      else out.push(part);
    }
    return `/${out.join('/')}`;
  }

  get(path: string): FileNode | null {
    if (path === '/') return this.root;
    let node: FileNode | undefined = this.root;
    for (const part of path.split('/').filter(Boolean)) {
      if (!node || node.type !== 'dir') return null;
      node = node.children.get(part);
    }
    return node ?? null;
  }

  parentOf(path: string): { dir: FileNode | null; name: string } {
    const idx = path.lastIndexOf('/');
    const dirPath = idx <= 0 ? '/' : path.slice(0, idx);
    return { dir: this.get(dirPath), name: path.slice(idx + 1) };
  }

  /** Create directories along a path (as root, used when building scenarios). */
  mkdirp(path: string, mode = 0o755, owner = 'root', group = owner): FileNode {
    let node = this.root;
    for (const part of path.split('/').filter(Boolean)) {
      let next = node.children.get(part);
      if (!next) {
        next = makeNode('dir', part, mode, owner, group);
        node.children.set(part, next);
      }
      node = next;
    }
    return node;
  }

  /** Add a file (as root, used when building scenarios). */
  put(path: string, content: string, mode = 0o644, owner = 'root', group = owner, mtime?: string): FileNode {
    const idx = path.lastIndexOf('/');
    const dir = this.mkdirp(path.slice(0, idx) || '/');
    const node = makeNode('file', path.slice(idx + 1), mode, owner, group, content, mtime);
    dir.children.set(node.name, node);
    return node;
  }

  user(name: string): User | undefined {
    return this.users.get(name);
  }

  /** rwx check for a user (root can read and write anything, and execute anything with an x bit). */
  can(node: FileNode, userName: string, what: 'r' | 'w' | 'x'): boolean {
    const bit = what === 'r' ? 4 : what === 'w' ? 2 : 1;
    if (userName === 'root') return what !== 'x' || node.type === 'dir' || (node.mode & 0o111) !== 0;
    const user = this.users.get(userName);
    if (node.owner === userName) return ((node.mode >> 6) & bit) !== 0;
    if (user && user.groups.includes(node.group)) return ((node.mode >> 3) & bit) !== 0;
    return (node.mode & bit) !== 0;
  }

  /** Can this user traverse every directory on the way to a path? */
  canReach(path: string, userName: string): boolean {
    let node: FileNode | undefined = this.root;
    const parts = path.split('/').filter(Boolean);
    for (let i = 0; i < parts.length; i++) {
      if (!node || node.type !== 'dir') return false;
      if (!this.can(node, userName, 'x')) return false;
      node = node.children.get(parts[i]);
    }
    return Boolean(node);
  }
}

export function modeString(node: FileNode): string {
  const m = node.mode;
  const t = node.type === 'dir' ? 'd' : '-';
  const tri = (shift: number, special: number, ch: string) => {
    const r = m & (4 << shift) ? 'r' : '-';
    const w = m & (2 << shift) ? 'w' : '-';
    const xBit = m & (1 << shift);
    const sp = m & special;
    const x = sp ? (xBit ? ch : ch.toUpperCase()) : xBit ? 'x' : '-';
    return r + w + x;
  };
  return t + tri(6, 0o4000, 's') + tri(3, 0o2000, 's') + tri(0, 0o1000, 't');
}

export function sizeOf(node: FileNode): number {
  return node.type === 'dir' ? 4096 : new TextEncoder().encode(node.content).length;
}
