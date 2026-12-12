import type { Alert } from "@packeteye/core";
import { stageOf, STAGES } from "./Topology";

export type StoryStep = { stage: (typeof STAGES)[number]; offsetMs: number; alert: Alert; others: number };

/**
 * The capture told in time order: one step per stage of an intrusion, placed at the moment its first
 * alert begins. It only rearranges alerts that were already raised; it adds no finding of its own.
 */
export function buildStory(alerts: Alert[], start: number): StoryStep[] {
  const by = new Map<(typeof STAGES)[number], Alert[]>();
  for (const a of alerts) {
    const s = stageOf(a);
    (by.get(s) ?? by.set(s, []).get(s)!).push(a);
  }
  const steps: StoryStep[] = [];
  for (const [stage, list] of by) {
    const sorted = [...list].sort((x, y) => x.firstSeen - y.firstSeen);
    steps.push({ stage, offsetMs: Math.max(0, sorted[0].firstSeen - start), alert: sorted[0], others: sorted.length - 1 });
  }
  return steps.sort((a, b) => a.offsetMs - b.offsetMs || STAGES.indexOf(a.stage) - STAGES.indexOf(b.stage));
}

/** mm:ss from the start of the capture, or h:mm:ss past an hour. */
export function clock(ms: number): string {
  const s = Math.floor(ms / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const pad = (n: number) => String(n).padStart(2, "0");
  return h ? `${h}:${pad(m)}:${pad(s % 60)}` : `${pad(m)}:${pad(s % 60)}`;
}
