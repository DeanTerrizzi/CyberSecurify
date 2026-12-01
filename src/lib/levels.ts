/** XP -> level curve. Level L starts at 40 * (L - 1)^2 XP. */
export function levelFromXp(xp: number): number {
  return Math.floor(Math.sqrt(Math.max(0, xp) / 40)) + 1;
}

export function xpForLevel(level: number): number {
  return 40 * (level - 1) ** 2;
}

export function levelProgress(xp: number) {
  const level = levelFromXp(xp);
  const start = xpForLevel(level);
  const end = xpForLevel(level + 1);
  return { level, start, end, into: xp - start, needed: end - start, fraction: (xp - start) / (end - start) };
}

const RANKS: { level: number; title: string; emoji: string }[] = [
  { level: 1, title: 'Guest', emoji: '🚪' },
  { level: 3, title: 'Apprentice', emoji: '🌱' },
  { level: 5, title: 'Help Desk Hero', emoji: '🎧' },
  { level: 7, title: 'Junior Analyst', emoji: '🔎' },
  { level: 9, title: 'Security Analyst', emoji: '🛡️' },
  { level: 11, title: 'Security Engineer', emoji: '🛠️' },
  { level: 13, title: 'Threat Hunter', emoji: '🏹' },
  { level: 15, title: 'Senior Engineer', emoji: '⚙️' },
  { level: 17, title: 'Principal Engineer', emoji: '🏗️' },
  { level: 19, title: 'Security Architect', emoji: '🏛️' },
  { level: 22, title: 'CISO', emoji: '👔' },
  { level: 25, title: 'Root', emoji: '👑' },
];

export function rankFor(level: number) {
  let rank = RANKS[0];
  for (const r of RANKS) if (level >= r.level) rank = r;
  return rank;
}

export function nextRank(level: number) {
  return RANKS.find((r) => r.level > level) ?? null;
}

export const ALL_RANKS = RANKS;

/**
 * The learner's shell prompt, which climbs with them: guest, then a normal user, then sudo rights,
 * then root (whose prompt ends in # instead of $).
 */
export function promptFor(level: number): string {
  const user = level >= 25 ? 'root' : level >= 13 ? 'sudoer' : level >= 5 ? 'user' : 'guest';
  return `${user}@cybersecurify:~${user === 'root' ? '#' : '$'}`;
}
