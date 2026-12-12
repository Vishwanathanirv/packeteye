import { anomalyScore, type IForestModel } from "../iforest";
import { FEATURE_LABELS, FLOW_FEATURES } from "../flows";

export type Contribution = { feature: string; label: string; value: number; typical: number; share: number };

/**
 * Which features made a flow look odd. Each feature in turn is put back to its typical value; how
 * far the score falls is that feature's share. Shares add up to 100% of what can be pinned on a
 * single feature. Nothing is hidden: the same forest scores the same numbers.
 */
export function attribute(m: IForestModel, x: number[]): { score: number; contributions: Contribution[] } {
  const score = anomalyScore(m, x);
  const ref = m.ref;
  if (!ref) return { score, contributions: [] };
  const drops = x.map((v, i) => {
    const y = x.slice();
    y[i] = ref[i];
    return Math.max(0, score - anomalyScore(m, y));
  });
  const total = drops.reduce((a, b) => a + b, 0);
  const contributions = x
    .map((value, i) => ({ feature: FLOW_FEATURES[i], label: FEATURE_LABELS[FLOW_FEATURES[i]], value, typical: ref[i], share: total > 0 ? drops[i] / total : 0 }))
    .filter((c) => c.share > 0.005)
    .sort((a, b) => b.share - a.share);
  return { score, contributions };
}

/**
 * Isotonic regression (pool adjacent violators): the best step function that never goes down as the
 * score goes up, fitted to labelled scores. Gives scores a meaning: 0.8 means about 80% of flows
 * with a score like that were attacks in the labelled set it was fitted on.
 */
export function fitCalibration(scores: number[], attack: boolean[]): { x: number[]; y: number[] } {
  const idx = scores.map((_, i) => i).sort((a, b) => scores[a] - scores[b]);
  const blocks: { lo: number; hi: number; sum: number; n: number }[] = [];
  for (const i of idx) {
    blocks.push({ lo: scores[i], hi: scores[i], sum: attack[i] ? 1 : 0, n: 1 });
    while (blocks.length > 1) {
      const b = blocks[blocks.length - 1];
      const a = blocks[blocks.length - 2];
      if (a.sum / a.n <= b.sum / b.n) break;
      blocks.splice(blocks.length - 2, 2, { lo: a.lo, hi: b.hi, sum: a.sum + b.sum, n: a.n + b.n });
    }
  }
  return { x: blocks.map((b) => b.lo), y: blocks.map((b) => b.sum / b.n) };
}

export function calibrated(m: IForestModel, score: number): number | undefined {
  const c = m.calib;
  if (!c || !c.x.length) return;
  let lo = 0;
  for (let i = 0; i < c.x.length; i++) if (c.x[i] <= score) lo = i;
  return c.y[lo];
}
