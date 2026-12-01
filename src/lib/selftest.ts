/**
 * Self-test for the mobile smoke builds only (built with VITE_CYBER_SELFTEST=1 in mobile.yml; release
 * builds never include it). Runs real Python (Pyodide + NumPy from the CDN), the compiled `cryptography`
 * package, and real C on Compiler Explorer inside the app, and logs the outcome for the emulator
 * scripts to check.
 */
import { runCompiled } from './compiled';
import { python } from './python';

const CRYPTO_CHECK = `import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = AESGCM.generate_key(bit_length=128)
nonce = os.urandom(12)
box = AESGCM(key)
print(box.decrypt(nonce, box.encrypt(nonce, b"attack at dawn", None), None).decode())`;

const C_CHECK = `#include <stdio.h>
int main(void) { int a[3] = {20, 21, 1}; printf("%d\\n", a[0] + a[1] + a[2]); return 0; }`;

export async function runSelfTest(): Promise<void> {
  try {
    const r = await python.run('import numpy as np\nprint(int(np.arange(10).sum()))', { timeoutMs: 90_000 });
    console.info(r.ok && r.output.includes('45') ? '[cybersecurify] python ok' : `[cybersecurify] python failed: ${r.phase} ${r.error ?? r.output}`);
  } catch (e) {
    console.info(`[cybersecurify] python failed: ${String(e)}`);
  }
  try {
    const r = await python.run(CRYPTO_CHECK, { timeoutMs: 240_000 });
    console.info(r.ok && r.output.includes('attack at dawn') ? '[cybersecurify] crypto ok' : `[cybersecurify] crypto failed: ${r.phase} ${r.error ?? r.output}`);
  } catch (e) {
    console.info(`[cybersecurify] crypto failed: ${String(e)}`);
  }
  try {
    const c = await runCompiled(C_CHECK, { lang: 'c', opt: '-O1' });
    console.info(c.ok && c.buildOk && c.stdout.includes('42') ? '[cybersecurify] c ok' : `[cybersecurify] c failed: ${c.error ?? c.diagnostics ?? c.stdout}`);
  } catch (e) {
    console.info(`[cybersecurify] c failed: ${String(e)}`);
  }
  await checkOnboardingSelection();
  await checkLabNeedsInteraction();
  await openCodeEditor();
}

/** A lesson that embeds a lab (tests/content.test.ts checks this pair stays valid). */
export const SELFTEST_LESSON = 'binary-and-hex';
export const SELFTEST_LAB = 'encoding-workbench';

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
const buttonWith = (re: RegExp) => [...document.querySelectorAll('button')].find((b) => re.test(b.textContent ?? ''));

/**
 * On a fresh install, step through onboarding and check that a chosen option looks different from the
 * others (a stylesheet bug once made selections invisible on every platform).
 */
async function checkOnboardingSelection(): Promise<void> {
  const { useProgress } = await import('@/store/progress');
  if (useProgress.getState().profile.onboarded) return;
  try {
    buttonWith(/Let.s go/)?.click();
    await pause(500);
    const input = document.querySelector('input');
    if (input) {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(input, 'Test');
      input.dispatchEvent(new Event('input', { bubbles: true }));
    }
    await pause(300);
    buttonWith(/Continue/)?.click();
    await pause(600);
    const options = [...document.querySelectorAll<HTMLButtonElement>('button[aria-pressed]')];
    options[2]?.click();
    await pause(500);
    const look = (b: HTMLElement | undefined) => (b ? `${getComputedStyle(b).borderTopColor}|${getComputedStyle(b).boxShadow}` : '');
    const visible = options.length >= 3 && options[2].getAttribute('aria-pressed') === 'true' && look(options[2]) !== look(options[0]);
    console.info(visible ? '[cybersecurify] onboarding selection visible' : `[cybersecurify] onboarding selection invisible (${options.length} options)`);
  } catch (e) {
    console.info(`[cybersecurify] onboarding selection invisible: ${String(e)}`);
  }
}

/** Opening a lesson with a lab inside must not award the lab's XP until the learner uses the lab. */
async function checkLabNeedsInteraction(): Promise<void> {
  const { useProgress } = await import('@/store/progress');
  if (!useProgress.getState().profile.onboarded) {
    useProgress.getState().completeOnboarding({ name: 'Test', avatar: '🐢', experience: 'some', role: 'soc', dailyGoal: 50 });
  }
  const before = useProgress.getState().xp;
  window.location.hash = `#/lesson/${SELFTEST_LESSON}`;
  await pause(4000);
  const s = useProgress.getState();
  console.info(!s.labs[SELFTEST_LAB] && s.xp === before ? '[cybersecurify] lab xp ok' : '[cybersecurify] lab xp awarded without interaction');
}

/**
 * Opens the Python sandbox with its editor centred on screen, so the Android script can tap the middle
 * of the screen to bring up the real on-screen keyboard and check the row of code keys.
 */
async function openCodeEditor(): Promise<void> {
  window.location.hash = '#/labs/python-sandbox';
  for (let i = 0; i < 60; i++) {
    await new Promise((r) => setTimeout(r, 500));
    const editor = document.querySelector('.cm-editor');
    if (!editor) continue;
    editor.scrollIntoView({ block: 'center' });
    await new Promise((r) => setTimeout(r, 800));
    const r = editor.getBoundingClientRect();
    console.info(`[cybersecurify] editor ready ${Math.round(r.top)}-${Math.round(r.bottom)} of ${window.innerHeight}`);
    return;
  }
  console.info('[cybersecurify] editor not found');
}
