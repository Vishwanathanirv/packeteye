import type { Alert } from "@packeteye/core";
import { clock, type StoryStep } from "./storyline";

/** The capture in time order, one line per stage of an intrusion. Choosing a step opens its alert. */
export function Story({ steps, onPick }: { steps: StoryStep[]; onPick: (a: Alert) => void }) {
  if (!steps.length) return null;
  return (
    <ol className="grid gap-px overflow-hidden rounded-sm bg-line sm:grid-cols-2 lg:grid-cols-4" aria-label="The capture in time order">
      {steps.map((s, i) => (
        <li key={s.stage} className="bg-surface">
          <button className="flex h-full w-full flex-col gap-1 p-3 text-left hover:bg-surface-2" onClick={() => onPick(s.alert)}>
            <span className="lcd text-[11px] text-faint">
              {i + 1}. +{clock(s.offsetMs)}
            </span>
            <span className="text-[12px] font-semibold uppercase tracking-wide text-accent">{s.stage}</span>
            <span className="text-[13px] leading-snug">{s.alert.title}</span>
            <span className="lcd truncate text-[11px] text-muted">
              {s.alert.src} → {s.alert.dst}
            </span>
            {s.others > 0 && <span className="text-[11.5px] text-faint">and {s.others} more in this stage</span>}
          </button>
        </li>
      ))}
    </ol>
  );
}
