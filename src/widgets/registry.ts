/** Metadata for every interactive lab. Components are registered separately in ./index.tsx. */

export type LabCategory = 'Foundations' | 'Cryptography' | 'Web Security' | 'Defense & SOC' | 'Systems & Exploitation' | 'Cloud & Identity' | 'AI & Risk' | 'Coding';

export interface LabMeta {
  id: string;
  title: string;
  description: string;
  category: LabCategory;
  icon: string;
  level: 'Beginner' | 'Intermediate' | 'Advanced';
  /** Guided experiments shown beside the lab. Markdown + math allowed. */
  experiments: string[];
  /** Lesson ids that use or explain this lab. */
  related?: string[];
  /** Release that introduced the lab (labs from the newest release get a NEW badge). */
  added?: string;
}

export const LAB_CATEGORIES: LabCategory[] = ['Foundations', 'Cryptography', 'Web Security', 'Defense & SOC', 'Systems & Exploitation', 'Cloud & Identity', 'AI & Risk', 'Coding'];

export const LABS: LabMeta[] = [
  /* ---------------------------------- Coding ---------------------------------- */
  {
    id: 'python-sandbox',
    title: 'Python Playground',
    description: 'Write and run Python right here: hashing, AES-GCM, log hunting, SQL injection and packet parsing examples to start from.',
    category: 'Coding',
    icon: 'Code',
    level: 'Beginner',
    experiments: [
      'In the Hashing example, change the target PIN. How long does the brute force take? What would a slow hash like bcrypt change?',
      'In AES-GCM, reuse the same nonce for two different messages and XOR the ciphertexts. What leaks?',
      'In Log hunting, add a line that makes a second IP trigger the alert.',
      'In SQL injection, try the payload `admin\'--` as the name with any password. Why does it work on the vulnerable version?',
    ],
  },
  {
    id: 'c-sandbox',
    title: 'C Playground',
    description: 'Compile and run C on Compiler Explorer with the sanitizers and stack protector switched on or off, and read the assembly the compiler generates.',
    category: 'Coding',
    icon: 'Cpu',
    level: 'Intermediate',
    experiments: [
      'Run the stack overflow with every protection off, then with AddressSanitizer. What does the report tell you that the silent run did not?',
      'Run it with only the stack protector. When does it detect the overflow, and why only then?',
      'In the integer example, switch on UndefinedBehaviorSanitizer. Which of the two overflows does it flag, and why not the other?',
      'Show the assembly at -O0 and -O2 for the same program. What did the optimiser remove?',
    ],
  },
];

export const labById: Record<string, LabMeta> = Object.fromEntries(LABS.map((l) => [l.id, l]));
