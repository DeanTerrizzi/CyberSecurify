import { Callout, Reveal } from '@/components/Callout';
import { CodeExercise } from '@/components/CodeExercise';
import { CompiledExercise } from '@/components/CompiledExercise';
import { Markdown } from '@/components/Markdown';
import { QuizBlock } from '@/components/Quiz';
import type { Block } from '@/content/types';
import { WidgetHost } from '@/widgets';

/** Renders one parsed content block (lessons and CTF challenge prompts). */
export function BlockView({ block, qOffset = 0 }: { block: Block; qOffset?: number }) {
  switch (block.type) {
    case 'md':
      return <Markdown>{block.text}</Markdown>;
    case 'quiz':
      return <QuizBlock questions={block.questions} startIndex={qOffset} />;
    case 'widget':
      return <WidgetHost id={block.id} props={block.props} />;
    case 'callout':
      return <Callout variant={block.variant} title={block.title} text={block.text} />;
    case 'exercise':
      return block.exercise.lang === 'python' ? <CodeExercise exercise={block.exercise} /> : <CompiledExercise exercise={block.exercise} />;
    case 'reveal':
      return <Reveal title={block.title} text={block.text} />;
  }
}
