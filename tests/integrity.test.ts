/**
 * Cross-file integrity checks: things that compile fine but break silently at runtime, such as an icon
 * name that falls back to the default, a link to a lesson that doesn't exist, or a lab embedded with a
 * setting it doesn't understand.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ctfChallenges, lessons } from '../src/content';
import { CTF_CATEGORIES } from '../src/content/curriculum';
import { ICONS } from '../src/content/icons';
import { MARKET } from '../src/content/market';
import { compareVersions, RELEASES } from '../src/content/releases';
import type { Block } from '../src/content/types';
import { OPERATIONS } from '../src/lib/sec/encoding';
import { SCENARIOS } from '../src/lib/shell/scenarios';
import { LABS, labById } from '../src/widgets/registry';

const ROOT = join(__dirname, '..');

function walk(dir: string, exts: string[]): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return walk(p, exts);
    return exts.some((e) => name.endsWith(e)) ? [p] : [];
  });
}

const SOURCE_FILES = walk(join(ROOT, 'src'), ['.ts', '.tsx']);
const read = (p: string) => readFileSync(p, 'utf8');

/** Every widget block in lessons and CTF prompts, with where it came from. */
function embeddedWidgets(): { where: string; id: string; props: Record<string, unknown> }[] {
  const out: { where: string; id: string; props: Record<string, unknown> }[] = [];
  const visit = (where: string, blocks: Block[] | undefined) => {
    for (const b of blocks ?? []) if (b.type === 'widget') out.push({ where, id: b.id, props: b.props });
  };
  for (const l of lessons) visit(`lesson ${l.id}`, l.blocks);
  for (const c of ctfChallenges) visit(`ctf ${c.id}`, c.promptBlocks);
  return out;
}

describe('integrity', () => {
  it('every icon name used in the app exists in ICONS', () => {
    const used = new Map<string, string>();
    for (const file of SOURCE_FILES) {
      for (const m of read(file).matchAll(/\bicon:\s*['"]([A-Z][A-Za-z0-9]*)['"]/g)) used.set(m[1], file.replace(ROOT, ''));
    }
    for (const file of walk(join(ROOT, 'src/content/flashcards'), ['.md'])) {
      const m = read(file).match(/^icon:\s*([A-Za-z0-9]+)\s*$/m);
      if (m) used.set(m[1], file.replace(ROOT, ''));
    }
    const missing = [...used].filter(([name]) => !(name in ICONS)).map(([name, where]) => `${name} (${where})`);
    expect(used.size).toBeGreaterThan(20);
    expect(missing).toEqual([]);
  });

  it('every literal /lesson/<id> link points to a real lesson', () => {
    const ids = new Set(lessons.map((l) => l.id));
    const broken: string[] = [];
    for (const file of SOURCE_FILES) {
      for (const m of read(file).matchAll(/\/lesson\/([a-z0-9-]+)/g)) if (!ids.has(m[1])) broken.push(`${file.replace(ROOT, '')}: ${m[1]}`);
    }
    expect(broken).toEqual([]);
  });

  it('the lab registry and the widget component map list the same labs', () => {
    const map = read(join(ROOT, 'src/widgets/index.tsx'));
    const mapped = new Set([...map.matchAll(/^\s*'([a-z0-9-]+)':\s*from\(/gm)].map((m) => m[1]));
    expect([...mapped].sort()).toEqual(LABS.map((l) => l.id).sort());
  });

  it('embedded labs exist and get settings they understand', () => {
    const labSource = walk(join(ROOT, 'src/widgets/labs'), ['.tsx']).map(read).join('\n');
    const cExamples = (() => {
      const src = read(join(ROOT, 'src/widgets/labs/sandbox.tsx'));
      const block = src.slice(src.indexOf('const C_EXAMPLES'));
      return new Set([...block.slice(0, block.indexOf('\n};')).matchAll(/^ {2}([a-z]+): \{/gm)].map((m) => m[1]));
    })();
    const problems: string[] = [];
    for (const { where, id, props } of embeddedWidgets()) {
      if (!labById[id]) problems.push(`${where}: unknown lab ${id}`);
      for (const key of Object.keys(props)) {
        if (!labSource.includes(`'${key}'`) && !labSource.includes(`props.${key}`)) problems.push(`${where}: ${id} ignores setting "${key}"`);
      }
      if (id === 'shell' && !(String(props.scenario) in SCENARIOS)) problems.push(`${where}: unknown shell scenario ${String(props.scenario)}`);
      if (id === 'encoding-workbench' && props.op !== undefined && !OPERATIONS.some((o) => o.id === props.op)) problems.push(`${where}: unknown workbench operation ${String(props.op)}`);
      if (id === 'c-sandbox' && props.example !== undefined && !cExamples.has(String(props.example))) problems.push(`${where}: unknown C example ${String(props.example)}`);
      if (id === 'sql-injection' && props.mode !== undefined && !['login', 'search'].includes(String(props.mode))) problems.push(`${where}: unknown SQL lab mode ${String(props.mode)}`);
    }
    expect(cExamples.size).toBeGreaterThanOrEqual(4);
    expect(problems).toEqual([]);
  });

  it('CTF challenges are complete and do not give their flags away', () => {
    // These two are "spot it in plain sight" exercises: noticing the leak is the lesson.
    const VISIBLE_BY_DESIGN = new Set(['ctf-osint-txt', 'ctf-osint-git']);
    expect(ctfChallenges.length).toBeGreaterThanOrEqual(30);
    for (const c of ctfChallenges) {
      expect(c.kind, c.id).toBe('flag');
      expect(CTF_CATEGORIES.some((cat) => cat.id === c.topic), `${c.id} category`).toBe(true);
      expect(c.hints.length, `${c.id} needs a hint`).toBeGreaterThan(0);
      expect(c.solution.length, `${c.id} needs a solution`).toBeGreaterThan(40);
      expect(c.promptBlocks?.length, `${c.id} prompt`).toBeGreaterThan(0);
      if (!VISIBLE_BY_DESIGN.has(c.id)) expect(c.prompt.includes(c.flag!), `${c.id} shows its flag in the prompt`).toBe(false);
    }
    for (const cat of CTF_CATEGORIES) expect(ctfChallenges.filter((c) => c.topic === cat.id).length, `${cat.id} challenges`).toBeGreaterThanOrEqual(5);
  });

  it('the job market snapshot was prepared for the newest release', () => {
    const newest = [...RELEASES].sort((a, b) => compareVersions(b.version, a.version))[0];
    expect(MARKET.preparedFor).toBe(newest.version);
    expect(MARKET.stats.every((s) => !s.source || MARKET.sources.some((src) => src.id === s.source))).toBe(true);
    for (const r of MARKET.roles) for (const e of r.evidence) if (e.source) expect(MARKET.sources.some((src) => src.id === e.source), `${r.role}: ${e.source}`).toBe(true);
  });

  it('the startup self-test lesson embeds the lab it checks', () => {
    const src = read(join(ROOT, 'src/lib/selftest.ts'));
    const lessonId = src.match(/SELFTEST_LESSON = '([^']+)'/)?.[1];
    const labId = src.match(/SELFTEST_LAB = '([^']+)'/)?.[1];
    const lesson = lessons.find((l) => l.id === lessonId);
    expect(lesson, `self-test lesson ${lessonId}`).toBeTruthy();
    expect(lesson!.blocks.some((b) => b.type === 'widget' && b.id === labId), `${lessonId} embeds ${labId}`).toBe(true);
  });
});
