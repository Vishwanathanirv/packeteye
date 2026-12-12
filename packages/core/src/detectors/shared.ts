import type { Alert, AlertType, Packet, Severity } from "../types";

/** How a detector raises an alert. `frames` are the frame numbers that show it. */
export type Raise = (type: AlertType, severity: Severity, ts: number, src: string, dst: string, title: string, description: string, evidence: Alert["evidence"], frames?: number[], key?: string) => void;

/** A sliding window of timestamped values. */
export class Window<T> {
  items: { ts: number; v: T }[] = [];
  push(ts: number, v: T, horizon: number) {
    this.items.push({ ts, v });
    const cut = ts - horizon;
    let i = 0;
    while (i < this.items.length && this.items[i].ts < cut) i++;
    if (i) this.items.splice(0, i);
    // Detectors rescan the window on every packet, so a flood of packets in one instant must not grow it without limit.
    if (this.items.length > 600) this.items.splice(0, this.items.length - 600);
  }
}

export const isPrivate = (ip: string) => ip.startsWith("10.") || ip.startsWith("192.168.") || /^172\.(1[6-9]|2\d|3[01])\./.test(ip) || ip.startsWith("169.254.");

export const frameOf = (p: Packet): number[] => (p.no !== undefined ? [p.no] : []);

/** First few and last few of a list of frame numbers, without repeats. */
export function pickFrames(all: number[], head = 4, tail = 3): number[] {
  const u = [...new Set(all)];
  if (u.length <= head + tail) return u;
  return [...u.slice(0, head), ...u.slice(-tail)];
}

/** Drops windows with nothing recent in them. */
export function prune<T>(m: Map<string, Window<T>>, now: number, horizon: number) {
  for (const [k, w] of m) if (!w.items.length || now - w.items[w.items.length - 1].ts > horizon) m.delete(k);
}
