import type { Tolerance } from '@/lib/expr';

export type TrackId = 'guest-access' | 'user-space' | 'sudo' | 'ring-0' | 'root-access';

export interface TrackTheme {
  /** Tailwind gradient stops, e.g. "from-emerald-400 to-teal-500". */
  gradient: string;
  text: string;
  soft: string;
  ring: string;
  dot: string;
  hex: string;
}

export interface TrackMeta {
  id: TrackId;
  title: string;
  level: string;
  tagline: string;
  description: string;
  icon: string;
  theme: TrackTheme;
}

export interface ModuleMeta {
  id: string;
  title: string;
  description: string;
  icon: string;
}

export interface Track extends TrackMeta {
  modules: Module[];
  lessonCount: number;
}

export interface Module extends ModuleMeta {
  trackId: TrackId;
  lessons: Lesson[];
  index: number;
}

export interface Choice {
  text: string;
  correct: boolean;
}

export interface Question {
  id: string;
  prompt: string;
  kind: 'single' | 'multi' | 'numeric';
  choices: Choice[];
  answer?: number;
  answerText?: string;
  tolerance?: Tolerance;
  explanation?: string;
  hint?: string;
}

export interface CodeExercise {
  id: string;
  title: string;
  /** Python runs locally in Pyodide; C and C++ run on Compiler Explorer once the learner opts in. */
  lang: 'python' | 'c' | 'cpp';
  /** C/C++ only: compiler flags for the tests (from ALLOWED_FLAGS). Defaults to the sanitizers. */
  flags?: string[];
  prompt: string;
  starter: string;
  solution: string;
  tests: string;
  hint?: string;
}

export type CalloutVariant = 'tip' | 'note' | 'warning' | 'key' | 'interview' | 'example' | 'history' | 'formula';

export type Block =
  | { type: 'md'; text: string }
  | { type: 'quiz'; questions: Question[] }
  | { type: 'widget'; id: string; props: Record<string, unknown> }
  | { type: 'callout'; variant: CalloutVariant; title?: string; text: string }
  | { type: 'exercise'; exercise: CodeExercise }
  | { type: 'reveal'; title: string; text: string };

export interface Lesson {
  id: string;
  title: string;
  summary: string;
  minutes: number;
  xp: number;
  tags: string[];
  added: string;
  trackId: TrackId;
  moduleId: string;
  /** Position inside its module (0-based). */
  order: number;
  /** Position in the whole curriculum (0-based). */
  globalIndex: number;
  blocks: Block[];
  questions: Question[];
  exercises: CodeExercise[];
  headings: { id: string; text: string }[];
  source: string;
}

export type ProblemKind = 'numeric' | 'choice' | 'open' | 'code' | 'flag';

export interface Problem {
  id: string;
  title: string;
  topic: string;
  difficulty: 1 | 2 | 3 | 4;
  tags: string[];
  kind: ProblemKind;
  prompt: string;
  answer?: number;
  answerText?: string;
  tolerance?: Tolerance;
  choices: Choice[];
  hints: string[];
  solution: string;
  source?: string;
  xp: number;
  added: string;
  /** Present when kind === 'code'. */
  exercise?: CodeExercise;
  /** Present when kind === 'flag' (CTF challenges): the exact flag, e.g. CY{...}. */
  flag?: string;
  /** CTF challenges: points awarded for the flag. */
  points?: number;
  /** CTF challenges: the prompt parsed into blocks, so it can embed labs such as the shell. */
  promptBlocks?: Block[];
}

export interface Flashcard {
  id: string;
  deckId: string;
  front: string;
  back: string;
}

export interface Deck {
  id: string;
  title: string;
  description: string;
  icon: string;
  cards: Flashcard[];
}

export interface ContentIssue {
  file: string;
  message: string;
}
