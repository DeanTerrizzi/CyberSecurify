import { useId } from 'react';
import { cn } from '@/lib/util';

export type MascotMood = 'happy' | 'wow' | 'think' | 'cheer' | 'sleepy';

const INK = '#0b1a16';

/**
 * Shellby, the CyberSecurify mascot: a friendly turtle whose shell is a shield (with a keyhole on top).
 * A shell for protection, and a shell for typing commands. Matches the turtle in the app icon
 * (assets/ and build/icon.svg).
 */
export function Mascot({ size = 96, mood = 'happy', className, float = true }: { size?: number; mood?: MascotMood; className?: string; float?: boolean }) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const shell = `cy-shell-${uid}`;
  const skin = `cy-skin-${uid}`;
  const shine = `cy-shine-${uid}`;

  const eyes = () => {
    switch (mood) {
      case 'cheer':
        return (
          <>
            <path d="M47 85 q5 -7 10 0" stroke={INK} strokeWidth="3.2" fill="none" strokeLinecap="round" />
            <path d="M63 85 q5 -7 10 0" stroke={INK} strokeWidth="3.2" fill="none" strokeLinecap="round" />
          </>
        );
      case 'sleepy':
        return (
          <>
            <path d="M47 84 q5 4 10 0" stroke={INK} strokeWidth="2.8" fill="none" strokeLinecap="round" />
            <path d="M63 84 q5 4 10 0" stroke={INK} strokeWidth="2.8" fill="none" strokeLinecap="round" />
          </>
        );
      case 'think':
        return (
          <>
            <ellipse cx="53" cy="83" rx="4" ry="4.8" fill={INK} />
            <ellipse cx="69" cy="83" rx="4" ry="4.8" fill={INK} />
            <circle cx="54.6" cy="81" r="1.5" fill="#fff" />
            <circle cx="70.6" cy="81" r="1.5" fill="#fff" />
          </>
        );
      default: {
        const big = mood === 'wow';
        return (
          <>
            <ellipse cx="52" cy="84" rx={big ? 5.2 : 4.3} ry={big ? 6.2 : 5.2} fill={INK} />
            <ellipse cx="68" cy="84" rx={big ? 5.2 : 4.3} ry={big ? 6.2 : 5.2} fill={INK} />
            <circle cx="53.5" cy="82" r={big ? 1.9 : 1.6} fill="#fff" />
            <circle cx="69.5" cy="82" r={big ? 1.9 : 1.6} fill="#fff" />
          </>
        );
      }
    }
  };

  const mouth = () => {
    switch (mood) {
      case 'wow':
        return <ellipse cx="60" cy="96" rx="3.2" ry="3.8" fill={INK} />;
      case 'think':
        return <path d="M55 94.5 q5 3 10 0.5" stroke={INK} strokeWidth="2.6" fill="none" strokeLinecap="round" />;
      case 'cheer':
        return <path d="M52 92 q8 10 16 0 z" fill={INK} />;
      case 'sleepy':
        return <path d="M57 95.5 q3 1.6 6 0" stroke={INK} strokeWidth="2.2" fill="none" strokeLinecap="round" />;
      default:
        return <path d="M54 93 q6 6 12 0" stroke={INK} strokeWidth="2.8" fill="none" strokeLinecap="round" />;
    }
  };

  return (
    <svg width={size} height={size} viewBox="0 0 120 120" className={cn(float && 'animate-float', 'drop-shadow-[0_10px_18px_rgba(16,185,129,0.35)]', className)} aria-hidden="true">
      <defs>
        <linearGradient id={shell} x1="0.2" y1="0" x2="0.8" y2="1">
          <stop offset="0" stopColor="#6ee7b7" />
          <stop offset="0.45" stopColor="#10b981" />
          <stop offset="1" stopColor="#047857" />
        </linearGradient>
        <radialGradient id={skin} cx="0.4" cy="0.3" r="0.75">
          <stop offset="0" stopColor="#ecfdf5" />
          <stop offset="0.55" stopColor="#a7f3d0" />
          <stop offset="1" stopColor="#6ee7b7" />
        </radialGradient>
        <radialGradient id={shine} cx="0.3" cy="0.2" r="0.7">
          <stop offset="0" stopColor="#fff" stopOpacity="0.6" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </radialGradient>
      </defs>
      {/* front flippers */}
      <ellipse cx="29" cy="99" rx="11.5" ry="7.5" transform="rotate(-18 29 99)" fill={`url(#${skin})`} />
      <ellipse cx="91" cy="99" rx="11.5" ry="7.5" transform="rotate(18 91 99)" fill={`url(#${skin})`} />
      {/* shield-shaped shell */}
      <path d="M13 72 C13 35 37 16 60 16 C83 16 107 35 107 72 Z" fill={`url(#${shell})`} />
      <path d="M13 72 C13 35 37 16 60 16 C83 16 107 35 107 72 Z" fill={`url(#${shine})`} />
      {/* scute pattern */}
      <g stroke="#065f46" strokeOpacity="0.55" strokeWidth="2" fill="none" strokeLinejoin="round">
        <path d="M60 28 L71.5 34.5 L71.5 48 L60 54.5 L48.5 48 L48.5 34.5 Z" />
        <path d="M48.5 34.5 L33 30 M71.5 34.5 L87 30 M48.5 48 L33 66 M71.5 48 L87 66 M60 54.5 L60 70" />
      </g>
      {/* keyhole */}
      <circle cx="60" cy="38.5" r="3.6" fill="#064e3b" />
      <path d="M57.4 40.5 L62.6 40.5 L61.4 47.5 L58.6 47.5 Z" fill="#064e3b" />
      {/* amber rim */}
      <rect x="9" y="66" width="102" height="11" rx="5.5" fill="#f59e0b" />
      <rect x="9" y="66" width="102" height="4" rx="2" fill="#fcd34d" opacity="0.7" />
      {/* head */}
      <circle cx="60" cy="87" r="21" fill={`url(#${skin})`} />
      {eyes()}
      {mouth()}
      <circle cx="45.5" cy="92" r="3" fill="#fb7185" opacity="0.45" />
      <circle cx="74.5" cy="92" r="3" fill="#fb7185" opacity="0.45" />
      {mood === 'think' && (
        <g fill="#6ee7b7">
          <circle cx="98" cy="22" r="2.2" />
          <circle cx="105" cy="15" r="3" />
          <circle cx="113" cy="7" r="3.8" />
        </g>
      )}
      {mood === 'cheer' && (
        <g fill="#fbbf24">
          <path d="M12 20 l2 5 5 2 -5 2 -2 5 -2 -5 -5 -2 5 -2z" />
          <path d="M103 22 l1.5 3.5 3.5 1.5 -3.5 1.5 -1.5 3.5 -1.5 -3.5 -3.5 -1.5 3.5 -1.5z" />
          <path d="M108 90 l1.5 3.5 3.5 1.5 -3.5 1.5 -1.5 3.5 -1.5 -3.5 -3.5 -1.5 3.5 -1.5z" />
        </g>
      )}
      {mood === 'sleepy' && (
        <text x="92" y="30" fontSize="14" fontWeight="700" fill="#10b981" fontFamily="sans-serif">
          z
        </text>
      )}
    </svg>
  );
}

export function SpeechBubble({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={cn('relative rounded-2xl border border-line bg-surface px-4 py-3 text-sm text-ink-soft shadow-sm', className)}>
      <span className="absolute top-1/2 -left-2 h-4 w-4 -translate-y-1/2 rotate-45 border-b border-l border-line bg-surface" />
      <div className="relative">{children}</div>
    </div>
  );
}
