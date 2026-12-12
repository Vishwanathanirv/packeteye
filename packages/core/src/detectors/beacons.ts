import { bowley, deltas, mad, median } from "../flows/stats";

export type BeaconResult = {
  /** True when the times look like a timer: a steady period with jitter, even with lost callbacks. */
  periodic: boolean;
  /** The period in milliseconds. */
  periodMs: number;
  /** Gaps that fit a whole number of periods, out of all gaps (1 = every gap fits). */
  fit: number;
  /** MAD of the one-period gaps divided by the period: the jitter, robust to outliers. */
  jitter: number;
  /** Bowley skewness of the one-period gaps (a timer's jitter is even on both sides). */
  skew: number;
  /** Gaps that were 2 or more periods long: missed callbacks. */
  missed: number;
  events: number;
  /** Chance that irregular, random timing would fit a period this well by luck. Small is convincing. */
  luck: number;
  /**
   * How often each gap length occurs, in log-spaced bins, for the chart. A timer shows one tall bar
   * at its period; a person shows a smear. (A spectrum of absolute times smears when jitter adds up
   * from one callback to the next, so the intervals are shown instead.)
   */
  profile: { fromMs: number; toMs: number; count: number }[];
  reason: string;
};

export type BeaconOptions = {
  minEvents: number;
  minPeriodMs: number;
  /** Largest MAD jitter, as a share of the period, still called a timer. */
  maxJitter: number;
  /** Smallest share of gaps that must fit. */
  minFit: number;
  /** Mean bytes per event above which it is bulk transfer (video, downloads), not a beacon. */
  bulkBytes: number;
  /** Largest chance, under random timing, of fitting this well. */
  maxLuck: number;
};

export const BEACON_DEFAULTS: BeaconOptions = { minEvents: 8, minPeriodMs: 2_000, maxJitter: 0.3, minFit: 0.8, bulkBytes: 256 * 1024, maxLuck: 0.0001 };

/** Chance of k or more successes in n tries that each succeed with chance q. */
function binomialTail(n: number, k: number, q: number): number {
  if (k <= 0) return 1;
  let pmf = Math.pow(1 - q, n);
  let sum = k === 0 ? pmf : 0;
  for (let i = 1; i <= n; i++) {
    pmf *= ((n - i + 1) / i) * (q / (1 - q));
    if (i >= k) sum += pmf;
  }
  return Math.min(1, sum);
}

function intervalProfile(gaps: number[], period: number): BeaconResult["profile"] {
  const lo = Math.max(100, period / 8);
  const hi = period * 6;
  const bins = Array.from({ length: 32 }, (_, i) => ({ fromMs: Math.round(lo * Math.pow(hi / lo, i / 32)), toMs: Math.round(lo * Math.pow(hi / lo, (i + 1) / 32)), count: 0 }));
  for (const g of gaps) {
    if (g < lo || g >= hi) continue;
    const i = Math.min(31, Math.floor((Math.log(g / lo) / Math.log(hi / lo)) * 32));
    bins[i].count++;
  }
  return bins;
}

/**
 * Decides whether event times (for example, connection starts to one destination) are a timer.
 *
 * The gaps are compared with their median. A gap of 2.0 times the median is a missed callback and
 * is divided by 2 before it is judged, so lost callbacks do not break the period. What is left is
 * judged by MAD, which ignores the odd outlier. A person browsing gives gaps all over the place
 * (large MAD, skewed); a bulk download gives a few huge transfers, which `bytes` rules out.
 */
export function analyzeBeacon(times: number[], bytes?: number[], opt: Partial<BeaconOptions> = {}): BeaconResult {
  const o = { ...BEACON_DEFAULTS, ...opt };
  const ts = [...times].sort((a, b) => a - b);
  const none = (reason: string, extra: Partial<BeaconResult> = {}): BeaconResult => ({ periodic: false, periodMs: 0, fit: 0, jitter: 1, skew: 0, missed: 0, events: ts.length, luck: 1, profile: [], reason, ...extra });
  if (ts.length < o.minEvents) return none(`only ${ts.length} events`);
  const gaps = deltas(ts).filter((g) => g > 0);
  if (gaps.length < o.minEvents - 1) return none("too few gaps");
  // The period is the smallest typical gap: lost callbacks only make gaps longer.
  const sorted = [...gaps].sort((a, b) => a - b);
  let period = sorted[Math.floor(sorted.length * 0.3)];
  // Refine: keep gaps within 40% of the estimate and take their median.
  for (let i = 0; i < 3; i++) {
    const near = gaps.filter((g) => g >= period * 0.6 && g <= period * 1.4);
    if (near.length) period = median(near);
  }
  if (period < o.minPeriodMs) return none(`period ${(period / 1000).toFixed(1)}s is shorter than ${o.minPeriodMs / 1000}s`, { periodMs: period });
  const per: number[] = [];
  let fit = 0;
  let single = 0;
  let missed = 0;
  for (const g of gaps) {
    const k = Math.max(1, Math.round(g / period));
    // A gap of k periods is allowed k jitters' worth of drift; the bands for 1, 2, 3 periods do not overlap.
    if (k <= 4 && Math.abs(g - k * period) <= 0.35 * period * Math.sqrt(k)) {
      fit++;
      per.push(g / k);
      if (k === 1) single++;
      else missed++;
    }
  }
  const fitShare = fit / gaps.length;
  // How likely is it that random (exponential) gaps with the same average fit this well? Each gap
  // counts as fitting if it lands in one of the bands around 1, 2, 3 or 4 periods.
  const mu = gaps.reduce((a, b) => a + b, 0) / gaps.length;
  let q = 0;
  for (let k = 1; k <= 4; k++) {
    const tol = 0.35 * period * Math.sqrt(k);
    q += Math.exp(-Math.max(0, k * period - tol) / mu) - Math.exp(-(k * period + tol) / mu);
  }
  const luck = binomialTail(gaps.length, fit, Math.min(0.95, Math.max(0.01, q)));
  const jitter = per.length ? mad(per) / period : 1;
  const skew = bowley(per);
  const mean = bytes && bytes.length ? bytes.reduce((a, b) => a + b, 0) / bytes.length : 0;
  const base = { periodMs: Math.round(period), fit: fitShare, jitter, skew, missed, events: ts.length, luck, profile: intervalProfile(gaps, period) };
  if (mean > o.bulkBytes) return { ...base, periodic: false, reason: `bulk transfer, ${Math.round(mean / 1024)} KB per event` };
  if (luck > o.maxLuck) return { ...base, periodic: false, reason: `random timing would fit this well ${(luck * 100).toFixed(1)}% of the time` };
  if (single / gaps.length < 0.6) return { ...base, periodic: false, reason: "most gaps are not a single period" };
  // A few lost callbacks are normal. Many gaps that are only "multiples" by luck are how random timing fakes a period.
  if (missed / gaps.length > 0.3) return { ...base, periodic: false, reason: `${Math.round((missed / gaps.length) * 100)}% of gaps are multi-period` };
  if (fitShare < o.minFit) return { ...base, periodic: false, reason: `only ${(fitShare * 100).toFixed(0)}% of gaps fit one period` };
  if (jitter > o.maxJitter) return { ...base, periodic: false, reason: `jitter ${(jitter * 100).toFixed(0)}% of the period` };
  // A timer's jitter is symmetric. Strong skew with a wide spread is a person or a retry loop.
  if (Math.abs(skew) > 0.6 && jitter > 0.15) return { ...base, periodic: false, reason: "gaps are lopsided" };
  return { ...base, periodic: true, reason: `${ts.length} events about every ${(period / 1000).toFixed(1)}s, jitter ${(jitter * 100).toFixed(0)}%, ${missed} missed` };
}
