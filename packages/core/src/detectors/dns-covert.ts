import { shannon } from "../flows/stats";
import type { Packet } from "../types";
import { frameOf, pickFrames, prune, Window, type Raise } from "./shared";

/** Common English letter pairs. A real word is mostly made of these; a generated name is not. */
const COMMON = new Set("th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr od bo sp rd do uc bu ei ov by rm ep tt oc fa ef cu rn sc gi pu cl mu mb"
  .split(" "));

/** Domains whose names rotate addresses on purpose. Not fast-flux. */
const ROTATING = /(?:^|\.)(?:akamai(?:edge|technologies|hd)?\.net|akadns\.net|edgekey\.net|edgesuite\.net|cloudfront\.net|fastly(?:lb)?\.net|cloudflare\.(?:net|com)|googleusercontent\.com|googlevideo\.com|gvt1\.com|apple\.com|icloud\.com|aaplimg\.com|azureedge\.net|msedge\.net|windowsupdate\.com|trafficmanager\.net|amazonaws\.com|awsglobalaccelerator\.com|edgecastcdn\.net|llnwd\.net|b-cdn\.net)\.?$/;

/** 0 (reads like words) to 1 (reads like a generated name). Looks at the first label only. */
export function dgaScore(label: string): number {
  const s = label.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (s.length < 7) return 0;
  const letters = s.replace(/[0-9]/g, "");
  const digits = s.length - letters.length;
  let run = 0;
  let maxRun = 0;
  let vowels = 0;
  for (const ch of letters) {
    if ("aeiou".includes(ch)) {
      vowels++;
      run = 0;
    } else maxRun = Math.max(maxRun, ++run);
  }
  let pairs = 0;
  let common = 0;
  for (let i = 0; i + 1 < letters.length; i++) {
    pairs++;
    if (COMMON.has(letters.slice(i, i + 2))) common++;
  }
  const vowelShare = letters.length ? vowels / letters.length : 0;
  let score = 0;
  if (shannon(s) >= 3.2) score += 0.25;
  if (maxRun >= 5) score += 0.25;
  else if (maxRun >= 4) score += 0.1;
  if (digits / s.length >= 0.15) score += 0.15;
  if (vowelShare < 0.18 || vowelShare > 0.6) score += 0.15;
  if (pairs && common / pairs < 0.45) score += 0.3;
  else if (pairs && common / pairs < 0.6) score += 0.1;
  return Math.min(1, score);
}

const first = (name: string) => name.split(".")[0];
const sld = (name: string) => name.split(".").slice(-2).join(".");

/**
 * Tells apart the three ways DNS gets abused: names that carry stolen data (handled by the main
 * engine as a tunnel), names a program generated to find its controller (DGA), and one name that
 * keeps moving between many addresses with very short lifetimes (fast flux).
 */
export class DnsCovert {
  private nx = new Map<string, Window<{ name: string; no?: number }>>();
  private flux = new Map<string, Window<{ ip: string; ttl: number; no?: number }>>();

  constructor(private raise: Raise, private cfg = { windowMs: 60_000, nxdomain: 10, distinct: 8, minScore: 0.5, fluxIps: 10, fluxTtl: 30, fluxNets: 3 }) {}

  packet(p: Packet): void {
    const d = p.dns;
    if (!d || d.service !== "dns" || !d.response || !p.dnsQuery) return;
    const name = p.dnsQuery;
    const c = this.cfg;
    if (d.rcode === 3) {
      // The client is the one that was refused: it received the answer.
      const w = this.nx.get(p.dst) ?? new Window();
      this.nx.set(p.dst, w);
      w.push(p.ts, { name, ...(p.no !== undefined ? { no: p.no } : {}) }, c.windowMs);
      const names = new Set(w.items.map((i) => sld(i.v.name)));
      if (w.items.length >= c.nxdomain && names.size >= c.distinct) {
        const scores = [...names].map((n) => dgaScore(first(n)));
        const mean = scores.reduce((a, b) => a + b, 0) / scores.length;
        if (mean >= c.minScore) {
          const sample = [...names].slice(0, 3).join(", ");
          this.raise("dga", "high", p.ts, p.dst, "DNS resolver", `Generated domain names from ${p.dst}`, `${p.dst} asked for ${names.size} different names that do not exist in ${c.windowMs / 1000}s, and they read like machine-made strings (${sample}). Malware that searches for its controller does this.`, { nxdomain: w.items.length, distinctDomains: names.size, avgLooksGenerated: Number(mean.toFixed(2)), sample }, pickFrames(w.items.flatMap((i) => (i.v.no !== undefined ? [i.v.no] : []))), `dga|${p.dst}`);
        }
      }
      return;
    }
    if (d.rcode !== 0 || ROTATING.test(name)) return;
    for (const a of d.answers) {
      if (a.type !== 1 && a.type !== 28) continue;
      const w = this.flux.get(name) ?? new Window();
      this.flux.set(name, w);
      w.push(p.ts, { ip: a.data, ttl: a.ttl, ...(p.no !== undefined ? { no: p.no } : {}) }, 10 * 60_000);
      const ips = new Set(w.items.map((i) => i.v.ip));
      const nets = new Set([...ips].map((ip) => (ip.includes(":") ? ip.split(":").slice(0, 2).join(":") : ip.split(".").slice(0, 2).join("."))));
      const low = w.items.every((i) => i.v.ttl <= c.fluxTtl);
      if (ips.size >= c.fluxIps && nets.size >= c.fluxNets && low) {
        this.raise("fast_flux", "high", p.ts, name, p.dst, `${name} keeps changing address`, `${name} answered with ${ips.size} different addresses in ${nets.size} networks within ten minutes, each valid for ${c.fluxTtl} seconds or less. Botnets hide their servers behind a name like this.`, { addresses: ips.size, networks: nets.size, maxTtl: Math.max(...w.items.map((i) => i.v.ttl)) }, pickFrames(w.items.flatMap((i) => (i.v.no !== undefined ? [i.v.no] : []))), `flux|${name}`);
      }
    }
  }

  sweep(now: number) {
    prune(this.nx, now, this.cfg.windowMs);
    prune(this.flux, now, 10 * 60_000);
  }
}

export { frameOf };
