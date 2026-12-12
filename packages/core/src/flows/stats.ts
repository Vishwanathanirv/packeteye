/** Robust statistics for event timing. Means and standard deviations break when a beacon has a few network hiccups; these do not. */

export const median = (xs: number[]): number => {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

export const quantile = (xs: number[], q: number): number => {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b);
  const i = (s.length - 1) * q;
  const lo = Math.floor(i);
  return s[lo] + (s[Math.min(s.length - 1, lo + 1)] - s[lo]) * (i - lo);
};

/** Median absolute deviation. */
export const mad = (xs: number[]): number => {
  const m = median(xs);
  return median(xs.map((x) => Math.abs(x - m)));
};

/** Bowley (quartile) skewness, from -1 to 1. Near 0 means the gaps are spread evenly around their middle. */
export const bowley = (xs: number[]): number => {
  const q1 = quantile(xs, 0.25);
  const q2 = quantile(xs, 0.5);
  const q3 = quantile(xs, 0.75);
  return q3 === q1 ? 0 : (q3 + q1 - 2 * q2) / (q3 - q1);
};

/** Shannon entropy in bits per symbol of a string. */
export function shannon(s: string): number {
  if (!s) return 0;
  const m = new Map<string, number>();
  for (const c of s) m.set(c, (m.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of m.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/** Gaps between consecutive sorted times. */
export const deltas = (ts: number[]): number[] => ts.slice(1).map((t, i) => t - ts[i]);
