import type { Badge } from "@/lib/verdicts";

export function Pill({ badge }: { badge: Badge }) {
  return <span className={`inline-block whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${badge.className}`}>{badge.label}</span>;
}

/** Attacker-controlled text: rendered as text, clipped, with the full value on hover. */
export function Untrusted({ value, max = 80 }: { value: string | null; max?: number }) {
  if (!value) return <span className="text-zinc-400">–</span>;
  const clipped = value.length > max ? `${value.slice(0, max)}…` : value;
  return (
    <span title={value} className="break-all font-mono text-xs">
      {clipped}
    </span>
  );
}
