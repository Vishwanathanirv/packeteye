import { flowVector } from "./flows";
import { anomalyScore, type IForestModel } from "./iforest";
import { attribute, calibrated } from "./detectors/ml-anomaly";
import { isSynOnly } from "./pcap";
import { RuleLimiter, type CompiledRule } from "./rules";
import { analyzeBeacon } from "./detectors/beacons";
import { DnsCovert } from "./detectors/dns-covert";
import { IcmpHttp } from "./detectors/icmp-http";
import { LateralRecon } from "./detectors/lateral-recon";
import { pickFrames } from "./detectors/shared";
import { BENIGN_NAMES, matchesName, type Suppress } from "./config-file";
import { describeJa4 } from "./tls";
import { MITRE, TCP, type Alert, type AlertType, type Flow, type Packet, type Severity } from "./types";

/** Tunable thresholds. Defaults follow common Suricata/Zeek-style heuristics. */
export type DetectorConfig = {
  portScan: { windowMs: number; distinctPorts: number };
  hostSweep: { windowMs: number; distinctHosts: number };
  synFlood: { windowMs: number; synPerSec: number; halfOpenRatio: number };
  bruteForce: { windowMs: number; attempts: number; ports: number[] };
  dnsTunnel: { windowMs: number; minQueries: number; entropy: number; labelLength: number };
  beacon: { minConnections: number; maxJitter: number; minIntervalMs: number };
  anomaly: { threshold: number; minBytes: number };
  /** A TLS fingerprint is "common" once this many internal hosts use it; until then it is rare. */
  tls: { commonHosts: number; learnMs: number; allow: string[]; deny: string[] };
  dedupMs: number;
  /** Names and alert types the analyst chose to leave out (from .packeteye.yaml). */
  suppress?: Suppress;
};

export const DEFAULT_CONFIG: DetectorConfig = {
  portScan: { windowMs: 15_000, distinctPorts: 25 },
  hostSweep: { windowMs: 30_000, distinctHosts: 20 },
  synFlood: { windowMs: 2_000, synPerSec: 200, halfOpenRatio: 0.85 },
  bruteForce: { windowMs: 60_000, attempts: 12, ports: [21, 22, 23, 3306, 3389, 5432, 5900] },
  dnsTunnel: { windowMs: 60_000, minQueries: 15, entropy: 3.6, labelLength: 24 },
  beacon: { minConnections: 8, maxJitter: 0.3, minIntervalMs: 2_000 },
  anomaly: { threshold: 0.7, minBytes: 2_000 },
  tls: { commonHosts: 3, learnMs: 10 * 60_000, allow: [], deny: [] },
  dedupMs: 60_000,
};

/** The isolation forest plus the TLS fingerprints seen on clean traffic. */
export type BaselineModel = IForestModel & { tlsClients?: string[] };

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  if (!s) return 0;
  const m = new Map<string, number>();
  for (const c of s) m.set(c, (m.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of m.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/** Registered domain approximation: last two labels (three for common two-level suffixes). */
export function baseDomain(name: string): string {
  const parts = name.split(".");
  const twoLevel = /^(co|com|net|org|gov|ac|edu)\.[a-z]{2}$/.test(parts.slice(-2).join("."));
  return parts.slice(twoLevel ? -3 : -2).join(".");
}

/** Sliding window of timestamped values. */
class Window<T> {
  items: { ts: number; v: T }[] = [];
  push(ts: number, v: T, horizon: number) {
    this.items.push({ ts, v });
    const cut = ts - horizon;
    let i = 0;
    while (i < this.items.length && this.items[i].ts < cut) i++;
    if (i) this.items.splice(0, i);
  }
}

type Emit = (a: Omit<Alert, "id" | "count" | "firstSeen" | "lastSeen"> & { ts: number; key?: string }) => void;
type Conn = { t: number; bytes: number; no?: number };

const isPrivate = (ip: string) => ip.startsWith("10.") || ip.startsWith("192.168.") || /^172\.(1[6-9]|2\d|3[01])\./.test(ip);

export class DetectionEngine {
  readonly alerts = new Map<string, Alert>();
  private seq = 0;
  private scans = new Map<string, Window<string>>();
  private sweeps = new Map<string, Window<string>>();
  private syns = new Map<string, Window<{ src: string; done: boolean }>>();
  private auth = new Map<string, Window<number>>();
  private dns = new Map<string, Window<string>>();
  private conns = new Map<string, Conn[]>();
  /** Frame numbers the packet or flow being looked at belongs to. Alerts raised meanwhile point at them. */
  private here: number[] = [];
  private chart: Alert["series"];
  /** Which name an address was last seen under, from DNS answers and TLS server names. */
  private names = new Map<string, string>();
  /** Server names seen in TLS hellos, kept apart: a sender chooses its own, so they can only veto a suppression, never grant one. */
  private sni = new Map<string, string>();
  /** Alerts left out because they match the built-in list of push and update services or the analyst's list. */
  readonly suppressed = { beaconing: 0, byType: 0 };
  private dnsCovert: DnsCovert;
  private lateral: LateralRecon;
  private icmpHttp: IcmpHttp;
  private lastSweep = 0;
  /** Which internal hosts present each TLS fingerprint. */
  readonly tlsClients = new Map<string, { hosts: Set<string>; snis: Set<string>; first: number; last: number; connections: number }>();
  private known = new Set<string>();
  private started = -1;
  rules: CompiledRule[] = [];
  readonly ruleHits = new Map<number, number>();
  private limiter = new RuleLimiter();

  constructor(public config: DetectorConfig = DEFAULT_CONFIG, public model: BaselineModel | null = null, private onAlert: (a: Alert, isNew: boolean) => void = () => {}) {
    for (const f of model?.tlsClients ?? []) this.known.add(f);
    const viaRaise = (type: AlertType, severity: Severity, ts: number, src: string, dst: string, title: string, description: string, evidence: Alert["evidence"], frames?: number[], key?: string) =>
      this.emit({ type, severity, ts, src, dst, title, description, mitre: MITRE[type], evidence, frames, key });
    this.dnsCovert = new DnsCovert(viaRaise);
    this.lateral = new LateralRecon(viaRaise);
    this.icmpHttp = new IcmpHttp(viaRaise);
  }

  setRules(rules: CompiledRule[]) {
    this.rules = rules;
    this.ruleHits.clear();
    this.limiter = new RuleLimiter();
  }

  private emit: Emit = (a) => {
    const key = a.key ?? `${a.type}|${a.src}|${a.dst}`;
    const prev = this.alerts.get(key);
    const frames = a.frames?.length ? a.frames : this.here;
    const chart = this.chart;
    this.chart = undefined;
    if (this.config.suppress?.types.includes(a.type)) {
      this.suppressed.byType++;
      return;
    }
    if (prev && a.ts - prev.lastSeen < this.config.dedupMs) {
      prev.count++;
      prev.lastSeen = a.ts;
      if (frames.length) prev.frames = pickFrames([...(prev.frames ?? []), ...frames]);
      if (chart) prev.series = chart;
      prev.evidence = { ...prev.evidence, ...a.evidence };
      if (rank(a.severity) > rank(prev.severity)) prev.severity = a.severity;
      this.onAlert(prev, false);
      return;
    }
    const alert: Alert = { id: `a${(this.seq++).toString(36)}`, type: a.type, severity: a.severity, title: a.title, description: a.description, src: a.src, dst: a.dst, mitre: a.mitre, evidence: a.evidence, count: 1, firstSeen: a.ts, lastSeen: a.ts, ...(frames.length ? { frames: pickFrames(frames) } : {}), ...(chart ? { series: chart } : {}) };
    this.alerts.set(key, alert);
    this.onAlert(alert, true);
  };

  private win<T>(m: Map<string, Window<T>>, k: string): Window<T> {
    let w = m.get(k);
    if (!w) m.set(k, (w = new Window<T>()));
    return w;
  }

  private raise(type: AlertType, severity: Severity, ts: number, src: string, dst: string, title: string, description: string, evidence: Alert["evidence"]) {
    this.emit({ type, severity, ts, src, dst, title, description, mitre: MITRE[type], evidence });
  }

  /** Packet-level detectors. */
  packet(p: Packet): void {
    const c = this.config;
    if (this.started < 0) this.started = p.ts;
    this.here = p.no !== undefined ? [p.no] : [];
    if (p.dns?.response) for (const ans of p.dns.answers) if ((ans.type === 1 || ans.type === 28) && p.dnsQuery && this.names.size < 50_000) this.names.set(ans.data, p.dnsQuery);
    if (p.tls?.sni && this.sni.size < 50_000) this.sni.set(p.dst, p.tls.sni);
    this.dnsCovert.packet(p);
    this.lateral.packet(p);
    this.icmpHttp.packet(p);
    if (p.proto === "arp") return;
    if (p.tls) this.tlsClient(p);
    for (const r of this.rules) {
      const matched = r.match(p);
      if (matched === null) continue;
      this.ruleHits.set(r.sid, (this.ruleHits.get(r.sid) ?? 0) + 1);
      if (!this.limiter.allow(r, p)) continue;
      this.emit({
        key: `rule:${r.sid}|${p.src}|${p.dst}`,
        type: "rule",
        severity: r.severity,
        ts: p.ts,
        src: p.src,
        dst: `${p.dst}:${p.dport}`,
        title: r.msg,
        description: `Rule ${r.sid} matched ${matched}${r.classtype ? ` (${r.classtype})` : ""}.`,
        mitre: r.mitre ? { id: r.mitre.id, name: r.mitre.name || r.msg, tactic: r.mitre.tactic } : MITRE.rule,
        evidence: { sid: r.sid, rev: r.rev, matched, ...(r.classtype ? { classtype: r.classtype } : {}), rule: r.text.slice(0, 240) },
      });
    }
    if (p.proto === "tcp" && isSynOnly(p)) {
      // Vertical scan: one source probing many ports on one host.
      const w = this.win(this.scans, `${p.src}>${p.dst}`);
      w.push(p.ts, String(p.dport), c.portScan.windowMs);
      const ports = new Set(w.items.map((i) => i.v)).size;
      if (ports >= c.portScan.distinctPorts) {
        this.raise("port_scan", ports > 200 ? "high" : "medium", p.ts, p.src, p.dst, `Port scan from ${p.src}`, `${p.src} probed ${ports} different ports on ${p.dst} in ${c.portScan.windowMs / 1000}s.`, { distinctPorts: ports, windowSec: c.portScan.windowMs / 1000 });
      }
      // Horizontal sweep: one source touching many hosts on the same port.
      const s = this.win(this.sweeps, `${p.src}:${p.dport}`);
      s.push(p.ts, p.dst, c.hostSweep.windowMs);
      const hosts = new Set(s.items.map((i) => i.v)).size;
      if (hosts >= c.hostSweep.distinctHosts) {
        this.raise("host_sweep", "medium", p.ts, p.src, `*:${p.dport}`, `Host sweep on port ${p.dport}`, `${p.src} contacted ${hosts} hosts on port ${p.dport} in ${c.hostSweep.windowMs / 1000}s.`, { distinctHosts: hosts, port: p.dport });
      }
      // SYN flood: very high SYN rate to one target with handshakes left half-open.
      const f = this.win(this.syns, p.dst);
      f.push(p.ts, { src: p.src, done: false }, c.synFlood.windowMs);
      const rate = f.items.length / (c.synFlood.windowMs / 1000);
      if (rate >= c.synFlood.synPerSec) {
        const halfOpen = f.items.filter((i) => !i.v.done).length / f.items.length;
        if (halfOpen >= c.synFlood.halfOpenRatio) {
          const sources = new Set(f.items.map((i) => i.v.src)).size;
          this.raise("syn_flood", sources > 50 ? "critical" : "high", p.ts, sources > 1 ? "multiple sources" : p.src, p.dst, sources > 50 ? `Distributed SYN flood (DDoS) on ${p.dst}` : `SYN flood on ${p.dst}`, `${Math.round(rate)} SYN/s with ${Math.round(halfOpen * 100)}% of handshakes never completed, from ${sources} source address${sources > 1 ? "es" : ""}.`, { synPerSec: Math.round(rate), halfOpenPct: Math.round(halfOpen * 100), sources });
        }
      }
    } else if (p.proto === "tcp" && (p.flags & TCP.ACK) && !(p.flags & TCP.SYN)) {
      const f = this.syns.get(p.dst);
      const pending = f?.items.find((i) => !i.v.done && i.v.src === p.src);
      if (pending) pending.v.done = true;
    }

    if (p.proto === "udp" && p.dnsQuery && p.dport === 53) {
      const name = p.dnsQuery;
      const base = baseDomain(name);
      const sub = name.slice(0, Math.max(0, name.length - base.length - 1));
      const w = this.win(this.dns, `${p.src}|${base}`);
      w.push(p.ts, sub, c.dnsTunnel.windowMs);
      if (w.items.length >= c.dnsTunnel.minQueries) {
        const subs = w.items.map((i) => i.v).filter(Boolean);
        const unique = new Set(subs).size;
        const avgEntropy = subs.reduce((a, s) => a + entropy(s.replace(/\./g, "")), 0) / Math.max(1, subs.length);
        const avgLen = subs.reduce((a, s) => a + s.length, 0) / Math.max(1, subs.length);
        if (unique / w.items.length > 0.8 && avgEntropy >= c.dnsTunnel.entropy && avgLen >= c.dnsTunnel.labelLength) {
          this.raise("dns_tunnel", "high", p.ts, p.src, base, `Possible DNS tunnelling to ${base}`, `${w.items.length} queries in a minute with random-looking subdomains (${avgEntropy.toFixed(1)} bits/char, ${Math.round(avgLen)} chars). Data may be leaving through DNS.`, { queries: w.items.length, uniqueSubdomains: unique, entropy: +avgEntropy.toFixed(2), avgLength: Math.round(avgLen), example: name.slice(0, 80) });
        }
      }
    }
  }

  /**
   * TLS client fingerprinting. Browsers and OS services are shared by many hosts; an implant's
   * TLS library is usually on one machine only. A fingerprint that few hosts use, talking to
   * the internet, after the learning period, is worth a look.
   */
  private tlsClient(p: Packet) {
    const fp = p.tls!.ja4;
    if (!isPrivate(p.src)) return;
    let c = this.tlsClients.get(fp);
    if (!c) this.tlsClients.set(fp, (c = { hosts: new Set(), snis: new Set(), first: p.ts, last: p.ts, connections: 0 }));
    c.hosts.add(p.src);
    if (p.tls!.sni && c.snis.size < 8) c.snis.add(p.tls!.sni);
    c.last = p.ts;
    c.connections++;
    const cfg = this.config.tls;
    const learning = p.ts - this.started < cfg.learnMs && !this.model?.tlsClients;
    if (learning || c.hosts.size >= cfg.commonHosts) this.known.add(fp);
    const denied = cfg.deny.includes(fp);
    if (isPrivate(p.dst) || (!denied && (this.known.has(fp) || cfg.allow.includes(fp)))) return;
    const known = describeJa4(fp);
    this.raise(
      "tls_fingerprint",
      denied ? "high" : !p.tls!.alpn ? "high" : "medium",
      p.ts,
      p.src,
      `${p.dst}:${p.dport}`,
      denied ? `Blocked TLS client on ${p.src}` : `Rare TLS client on ${p.src}`,
      `${p.src} opened an encrypted connection to ${p.dst} with a TLS fingerprint ${denied ? "on the deny list" : `used by ${c.hosts.size} host${c.hosts.size > 1 ? "s" : ""} on this network, unlike the browsers and services around it`}.${p.tls!.alpn ? "" : " It offered no ALPN, which browsers always do."}${known ? ` It matches the profile "${known}".` : ""}`,
      { ja4: fp, sni: p.tls!.sni ?? "(none)", alpn: p.tls!.alpn ?? "(none)", hostsWithFingerprint: c.hosts.size, connections: c.connections, ...(known ? { profile: known } : {}) },
    );
  }

  /** Flow-level detectors, run when a flow finishes. */
  flow(f: Flow): void {
    const c = this.config;
    this.here = [...(f.nos ?? []), ...(f.lastNo !== undefined ? [f.lastNo] : [])];
    if (f.proto === "tcp" && c.bruteForce.ports.includes(f.dport) && f.syn > 0) {
      const w = this.win(this.auth, `${f.src}>${f.dst}:${f.dport}`);
      w.push(f.start, f.last - f.start, c.bruteForce.windowMs);
      const short = w.items.filter((i) => i.v < 8_000).length;
      if (short >= c.bruteForce.attempts) {
        const svc = { 21: "FTP", 22: "SSH", 23: "Telnet", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC" }[f.dport] ?? `port ${f.dport}`;
        this.raise("brute_force", short > 50 ? "high" : "medium", f.last, f.src, `${f.dst}:${f.dport}`, `${svc} brute force against ${f.dst}`, `${short} short-lived ${svc} connections from ${f.src} in ${c.bruteForce.windowMs / 1000}s, typical of password guessing.`, { attempts: short, service: svc });
      }
    }

    // Beaconing: connections to the same destination at suspiciously regular intervals.
    if (f.proto === "tcp" && f.syn > 0 && !isPrivate(f.dst)) {
      const k = `${f.src}>${f.dst}:${f.dport}`;
      const starts = this.conns.get(k) ?? [];
      starts.push({ t: f.start, bytes: f.bytes, ...(f.nos?.length ? { no: f.nos[0] } : {}) });
      if (starts.length > 60) starts.shift();
      this.conns.set(k, starts);
      if (starts.length >= c.beacon.minConnections) {
        const b = analyzeBeacon(starts.map((s) => s.t), starts.map((s) => s.bytes), { minEvents: c.beacon.minConnections, minPeriodMs: c.beacon.minIntervalMs, maxJitter: c.beacon.maxJitter });
        const mean = b.periodMs;
        const cv = b.jitter;
        const known = this.names.get(f.dst);
        const sni = this.sni.get(f.dst);
        const listed = (n: string | undefined) => matchesName(n, BENIGN_NAMES) || matchesName(n, c.suppress?.domains ?? []);
        // Left out only when a DNS answer names the address as a listed service and any server name in the hello agrees.
        if (b.periodic && listed(known) && (!sni || listed(sni))) {
          this.suppressed.beaconing++;
        } else if (b.periodic) {
          this.chart = { kind: "intervals", bins: b.profile, periodMs: b.periodMs };
          this.raise("beaconing", "high", f.last, f.src, `${f.dst}:${f.dport}`, `Beaconing from ${f.src}`, `${starts.length} connections to ${f.dst}:${f.dport} about every ${(mean / 1000).toFixed(1)}s, with ${Math.round(cv * 100)}% jitter${b.missed ? ` and ${b.missed} missed` : ""}. Malware often "phones home" like this.`, { connections: starts.length, intervalSec: +(mean / 1000).toFixed(1), jitterPct: Math.round(cv * 100), missedCallbacks: b.missed, gapsThatFitPct: Math.round(b.fit * 100) });
        }
      }
    }

    if (this.model && f.bytes >= c.anomaly.minBytes) {
      const vec = flowVector(f);
      const score = anomalyScore(this.model, vec);
      if (score >= c.anomaly.threshold) {
        const why = attribute(this.model, vec).contributions.slice(0, 3);
        const conf = calibrated(this.model, score);
        if (why.length) this.chart = { kind: "drivers", items: why.map((w) => ({ label: w.label, share: w.share })) };
        this.raise("anomaly", score > 0.78 ? "medium" : "low", f.last, f.src, `${f.dst}:${f.dport}`, `Unusual ${f.proto.toUpperCase()} flow from ${f.src}`, `This flow looks unlike normal traffic on the network (isolation-forest score ${score.toFixed(2)}): ${f.packets} packets, ${(f.bytes / 1024).toFixed(1)} KB, ${Math.round((f.last - f.start) / 1000)}s.`, { score: +score.toFixed(3), ...(conf !== undefined ? { attackLikelihoodPct: Math.round(conf * 100) } : {}), ...(why.length ? { drivers: why.map((w) => `${w.label} ${Math.round(w.share * 100)}%`).join(", ") } : {}), bytes: f.bytes, packets: f.packets, upstreamPct: Math.round((f.fwdBytes / Math.max(1, f.bytes)) * 100) });
      }
    }
  }

  /** Drops stale state; call every few seconds. */
  sweep(now: number) {
    if (now - this.lastSweep < 5_000) return;
    this.lastSweep = now;
    const prune = <T>(m: Map<string, Window<T>>, horizon: number) => {
      for (const [k, w] of m) if (!w.items.length || now - w.items[w.items.length - 1].ts > horizon) m.delete(k);
    };
    prune(this.scans, this.config.portScan.windowMs);
    prune(this.sweeps, this.config.hostSweep.windowMs);
    prune(this.syns, this.config.synFlood.windowMs);
    prune(this.auth, this.config.bruteForce.windowMs);
    prune(this.dns, this.config.dnsTunnel.windowMs);
    for (const [k, s] of this.conns) if (now - s[s.length - 1].t > 10 * 60_000) this.conns.delete(k);
    this.dnsCovert.sweep(now);
    this.lateral.sweep(now);
    this.icmpHttp.sweep(now);
    for (const [k, a] of this.alerts) if (now - a.lastSeen > 6 * 60 * 60_000) this.alerts.delete(k);
    this.limiter.prune(now);
  }
}

const rank = (s: Severity) => ({ low: 0, medium: 1, high: 2, critical: 3 })[s];
