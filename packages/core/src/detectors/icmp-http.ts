import { shannon } from "../flows/stats";
import type { Packet } from "../types";
import { frameOf, pickFrames, prune, Window, type Raise } from "./shared";

/** Data hidden where nobody looks: ICMP echo payloads and HTTP headers. */
export class IcmpHttp {
  private icmp = new Map<string, Window<{ entropy: number; no?: number }>>();
  private cookies = new Map<string, Window<{ value: string; no?: number }>>();

  constructor(private raise: Raise, private cfg = { icmpPackets: 8, icmpEntropy: 4.5, windowMs: 60_000, cookies: 6, cookieLen: 40, cookieEntropy: 4.2, cookieWindowMs: 5 * 60_000 }) {}

  packet(p: Packet): void {
    const c = this.cfg;
    if (p.proto === "icmp" && p.icmp && (p.icmp.type === 8 || p.icmp.type === 128 || p.icmp.type === 0 || p.icmp.type === 129) && !p.icmp.standard && p.payloadLen >= 16) {
      const k = `${p.src}>${p.dst}`;
      const w = this.icmp.get(k) ?? new Window();
      this.icmp.set(k, w);
      w.push(p.ts, { entropy: p.icmp.entropy, ...(p.no !== undefined ? { no: p.no } : {}) }, c.windowMs);
      const mean = w.items.reduce((a, i) => a + i.v.entropy, 0) / w.items.length;
      if (w.items.length >= c.icmpPackets && mean >= c.icmpEntropy) {
        this.raise("icmp_tunnel", "high", p.ts, p.src, p.dst, `Data inside pings from ${p.src}`, `${p.src} sent ${w.items.length} pings to ${p.dst} whose contents are not the standard padding and look random (${mean.toFixed(1)} bits per byte). Real ping tools send the same pattern every time; this carries data.`, { pings: w.items.length, entropyBitsPerByte: Number(mean.toFixed(1)), avgPayload: p.payloadLen }, pickFrames(w.items.flatMap((i) => (i.v.no !== undefined ? [i.v.no] : []))), `icmp|${k}`);
      }
    }
    const h = p.http;
    if (h?.cookie && h.cookie.length >= c.cookieLen && h.host) {
      const k = `${p.src}>${h.host}`;
      const w = this.cookies.get(k) ?? new Window();
      this.cookies.set(k, w);
      w.push(p.ts, { value: h.cookie, ...(p.no !== undefined ? { no: p.no } : {}) }, c.cookieWindowMs);
      // A real session cookie repeats. A channel carries something new in every request.
      const distinct = new Set(w.items.map((i) => i.v.value));
      const random = [...distinct].filter((v) => shannon(v) >= c.cookieEntropy).length;
      if (distinct.size >= c.cookies && random >= c.cookies) {
        this.raise("http_covert", "high", p.ts, p.src, h.host, `Data in cookies sent to ${h.host}`, `${p.src} sent ${distinct.size} different long, random-looking Cookie values to ${h.host} in five minutes. A session cookie stays the same; one that changes every time can carry data out.`, { requests: w.items.length, distinctCookies: distinct.size }, pickFrames(w.items.flatMap((i) => (i.v.no !== undefined ? [i.v.no] : []))), `cookie|${k}`);
      }
    }
  }

  sweep(now: number) {
    prune(this.icmp, now, this.cfg.windowMs);
    prune(this.cookies, now, this.cfg.cookieWindowMs);
  }
}

export { frameOf };
