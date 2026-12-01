// Runs every coding exercise's reference solution against its tests in the same runtime the app uses:
// Python in Pyodide (with the bundled security libraries loaded on demand), C and C++ on Compiler
// Explorer (godbolt.org) with the same harness, flags and verdict rules as the app. Also checks that
// the starter code does NOT pass, so the tests are meaningful.
//
// Usage: npm run check:exercises
//   or:  node scripts/check-exercises.mjs src/content [--only=exercise-id] [--skip-compiled] [--only-compiled]
import { loadPyodide } from 'pyodide';
import fs from 'node:fs';
import path from 'node:path';
// The C/C++ harness is the app's own code (Node strips the TypeScript types).
import { compileOnGodbolt } from '../src/lib/godbolt.ts';
import { DEFAULT_TEST_FLAGS, DEFAULT_TEST_OPT, judge, withTests } from '../src/lib/compiled-core.ts';

const args = process.argv.slice(2);
const only = args.find((a) => a.startsWith('--only='))?.slice('--only='.length);
const skipCompiled = args.includes('--skip-compiled');
const onlyCompiled = args.includes('--only-compiled');
const root = args.find((a) => !a.startsWith('--')) ?? 'src/content';
// Packages fetched from the CDN are cached here, so repeated local runs don't download them again.
const cacheDir = path.resolve('node_modules/.cache/pyodide-packages');

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? walk(path.join(dir, d.name)) : d.name.endsWith('.md') ? [path.join(dir, d.name)] : []));
}

function sections(text) {
  const out = {};
  let cur = null;
  const header = {};
  for (const line of text.split('\n')) {
    const m = line.match(/^---\s*([a-z][\w-]*)\s*$/i);
    if (m) {
      cur = m[1].toLowerCase();
      out[cur] = [];
      continue;
    }
    if (cur) out[cur].push(line);
    else {
      const h = line.match(/^([A-Za-z_][\w-]*)\s*:\s*(.*)$/);
      if (h) header[h[1].toLowerCase()] = h[2].trim();
    }
  }
  for (const k of Object.keys(out)) out[k] = out[k].join('\n').trim();
  return { header, out };
}

function extract(file) {
  const text = fs.readFileSync(file, 'utf8');
  const blocks = [];
  const re = /^:::(exercise|problem)\s*$([\s\S]*?)^:::\s*$/gm;
  let m;
  while ((m = re.exec(text))) {
    const { header, out } = sections(m[2]);
    const lang = ['c', 'cpp'].includes((header.lang ?? '').toLowerCase()) ? header.lang.toLowerCase() : 'python';
    const flags = header.flags ? header.flags.split(/\s+/).filter(Boolean) : undefined;
    if (m[1] === 'exercise') blocks.push({ id: header.id, file, lang, flags, starter: out.starter ?? '', solution: out.solution ?? '', tests: out.tests ?? '' });
    else if (out.starter !== undefined && out.tests) blocks.push({ id: header.id, file, lang, flags, starter: out.starter, solution: out.reference ?? '', tests: out.tests });
  }
  return blocks;
}

/* ------------------------------ C / C++ (godbolt) ------------------------------ */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function runCompiled(ex, code) {
  const request = { source: withTests(code, ex.tests, ex.lang), mode: 'run', lang: ex.lang, opt: DEFAULT_TEST_OPT, flags: ex.flags?.length ? ex.flags : DEFAULT_TEST_FLAGS };
  for (let attempt = 1; attempt <= 4; attempt++) {
    const res = await compileOnGodbolt((url, init) => fetch(url, init), request);
    // Retry only when the service itself failed (unreachable, rate limited, 5xx).
    if (!res.ok && attempt < 4) {
      await sleep(5000 * attempt);
      continue;
    }
    const v = judge(res);
    return v.passed ? null : `${v.kind}: ${v.message.split('\n').slice(0, 3).join(' | ')}`;
  }
  return 'unreachable';
}

/* --------------------------------- Python ---------------------------------- */
let py = null;
async function runPython(ex, code) {
  if (!py) {
    fs.mkdirSync(cacheDir, { recursive: true });
    py = await loadPyodide({ packageCacheDir: cacheDir });
    await py.loadPackage(['numpy', 'pandas'], { messageCallback: () => {} });
  }
  const ns = py.globals.get('dict')();
  try {
    await py.loadPackagesFromImports(code + '\n' + ex.tests, { messageCallback: () => {} });
    await py.runPythonAsync(code, { globals: ns });
    await py.runPythonAsync(ex.tests, { globals: ns });
    return null;
  } catch (e) {
    return String(e.message ?? e).split('\n').slice(-3).join(' | ');
  } finally {
    ns.destroy();
  }
}

const all = walk(root)
  .flatMap(extract)
  .filter((e) => !only || e.id === only)
  .filter((e) => !(skipCompiled && e.lang !== 'python'))
  .filter((e) => !(onlyCompiled && e.lang === 'python'));
const compiledCount = all.filter((e) => e.lang !== 'python').length;
console.log(`Found ${all.length} exercises (${all.length - compiledCount} Python, ${compiledCount} C/C++${skipCompiled ? ', C/C++ skipped' : ''})`);
let failures = 0;
for (const ex of all) {
  const started = Date.now();
  const run = (code) => (ex.lang === 'python' ? runPython(ex, code) : runCompiled(ex, code));
  const solErr = ex.solution ? await run(ex.solution) : 'no reference solution';
  const starterErr = await run(ex.starter);
  const ok = solErr === null && starterErr !== null;
  if (!ok) failures++;
  const secs = ((Date.now() - started) / 1000).toFixed(1);
  const tag = ex.lang === 'python' ? '' : `[${ex.lang}] `;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${tag}${ex.id} (${secs}s)${solErr ? `\n      solution failed: ${solErr}` : ''}${starterErr === null ? '\n      WARNING: starter code already passes the tests' : ''}`);
}
console.log(failures ? `\n${failures} problem(s)` : '\nAll exercises OK');
process.exit(failures ? 1 : 0);
