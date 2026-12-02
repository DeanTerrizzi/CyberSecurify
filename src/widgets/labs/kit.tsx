/** Small building blocks shared by the security labs. */
import type { ReactNode } from 'react';
import { cn } from '@/lib/util';

export function Field({ label, value, onChange, placeholder, mono = true, invalid, hint }: { label: ReactNode; value: string; onChange: (v: string) => void; placeholder?: string; mono?: boolean; invalid?: boolean; hint?: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-semibold text-muted">{label}</span>
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        autoCapitalize="off"
        autoCorrect="off"
        spellCheck={false}
        className={cn('w-full rounded-xl border bg-surface px-3 py-2 text-sm text-ink outline-none focus:border-brand', mono && 'font-mono', invalid ? 'border-rose-400' : 'border-line')}
      />
      {hint && <span className="mt-1 block text-xs text-faint">{hint}</span>}
    </label>
  );
}

export function Area({ label, value, onChange, rows = 4, placeholder }: { label: ReactNode; value: string; onChange: (v: string) => void; rows?: number; placeholder?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-semibold text-muted">{label}</span>
      <textarea
        value={value}
        rows={rows}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        autoCapitalize="off"
        autoCorrect="off"
        spellCheck={false}
        className="w-full resize-y rounded-xl border border-line bg-surface px-3 py-2 font-mono text-sm text-ink outline-none focus:border-brand"
      />
    </label>
  );
}

export function Mono({ children, className, label }: { children: ReactNode; className?: string; label?: ReactNode }) {
  return (
    <div>
      {label && <div className="mb-1 text-xs font-semibold text-muted">{label}</div>}
      <pre className={cn('max-h-72 overflow-auto rounded-xl border border-line bg-[var(--cy-code-bg)] px-3 py-2 font-mono text-[12.5px] leading-relaxed break-all whitespace-pre-wrap text-ink-soft', className)}>{children}</pre>
    </div>
  );
}

export function KeyVal({ rows, className }: { rows: [ReactNode, ReactNode][]; className?: string }) {
  return (
    <dl className={cn('grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm', className)}>
      {rows.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="font-mono break-all text-ink">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export const LAYER_COLORS: Record<string, string> = {
  Ethernet: 'bg-slate-400/25',
  IPv4: 'bg-sky-400/25',
  TCP: 'bg-amber-400/30',
  UDP: 'bg-amber-400/30',
  ICMP: 'bg-amber-400/30',
  Payload: 'bg-emerald-400/30',
};

/** Hex bytes with optional highlighted ranges (e.g. packet fields). */
export function HexView({ bytes, ranges = [], active, onHover, width = 16 }: { bytes: Uint8Array; ranges?: { from: number; to: number; cls: string; key: string }[]; active?: string | null; onHover?: (key: string | null) => void; width?: number }) {
  const rangeOf = (i: number) => ranges.find((r) => i >= r.from && i < r.to);
  const rows: number[] = [];
  for (let i = 0; i < bytes.length; i += width) rows.push(i);
  return (
    <div className="overflow-x-auto rounded-xl border border-line bg-[var(--cy-code-bg)] p-3 font-mono text-[12px] leading-6">
      {rows.map((start) => (
        <div key={start} className="flex gap-3 whitespace-nowrap">
          <span className="text-faint">{start.toString(16).padStart(4, '0')}</span>
          <span className="flex flex-wrap">
            {Array.from(bytes.subarray(start, start + width)).map((b, j) => {
              const i = start + j;
              const r = rangeOf(i);
              return (
                <span
                  key={i}
                  onMouseEnter={() => onHover?.(r?.key ?? null)}
                  onMouseLeave={() => onHover?.(null)}
                  className={cn('px-[3px] text-ink-soft', r?.cls, r && active === r.key && 'outline outline-1 outline-brand')}
                >
                  {b.toString(16).padStart(2, '0')}
                </span>
              );
            })}
          </span>
        </div>
      ))}
    </div>
  );
}
