import type { Packet } from "../types";
import { isSynOnly } from "../pcap";
import { frameOf, isPrivate, pickFrames, prune, Window, type Raise } from "./shared";

const LATERAL_PORTS: Record<number, string> = { 445: "SMB", 3389: "RDP", 88: "Kerberos", 5985: "WinRM", 135: "RPC", 22: "SSH" };

/**
 * East-west attacks: someone already inside the network looking around or listening in. ARP
 * spoofing, name-service poisoning (Responder style), sweeps of internal file shares and remote
 * desktop, passwords sent in the clear, and fragments used to dodge inspection.
 */
export class LateralRecon {
  private arp = new Map<string, string>(); // ip -> mac
  private claims = new Map<string, Window<{ ip: string; no?: number }>>(); // mac -> recent claims
  private gratuitous = new Map<string, Window<number | undefined>>();
  private llmnr = new Map<string, Window<{ name: string; no?: number }>>();
  private nbns = new Map<string, Window<number | undefined>>();
  private sweeps = new Map<string, Window<{ dst: string; no?: number }>>();
  private frags = new Map<string, Window<number | undefined>>();
  private seenCred = new Set<string>();

  constructor(private raise: Raise, private cfg = { arpIps: 4, arpWindowMs: 30_000, gratuitous: 20, poisonNames: 4, nbnsReplies: 8, sweepHosts: 10, sweepMs: 60_000, fragCount: 20, dnsFrags: 3 }) {}

  packet(p: Packet): void {
    const c = this.cfg;
    const no = p.no;
    if (p.proto === "arp" && p.arp) {
      const a = p.arp;
      if (a.op === 2 || a.spa === a.tpa) {
        const known = this.arp.get(a.spa);
        if (known && known !== a.sha && a.spa !== "0.0.0.0") {
          this.raise("arp_spoof", "critical", p.ts, a.sha, a.spa, `Two machines claim ${a.spa}`, `${a.spa} was at ${known}, and now ${a.sha} says it is ${a.spa}. Someone is pretending to be that machine so traffic passes through them first.`, { ip: a.spa, firstMac: known, secondMac: a.sha }, frameOf(p), `arp|${a.spa}`);
        }
        if (!known) this.arp.set(a.spa, a.sha);
        const w = this.claims.get(a.sha) ?? new Window();
        this.claims.set(a.sha, w);
        w.push(p.ts, { ip: a.spa, ...(no !== undefined ? { no } : {}) }, c.arpWindowMs);
        const ips = new Set(w.items.map((i) => i.v.ip));
        if (ips.size >= c.arpIps) this.raise("arp_spoof", "high", p.ts, a.sha, [...ips].slice(0, 3).join(", "), `One machine claims ${ips.size} addresses`, `${a.sha} announced ${ips.size} different IP addresses in ${c.arpWindowMs / 1000}s. A normal machine has one.`, { mac: a.sha, addresses: ips.size }, pickFrames(w.items.flatMap((i) => (i.v.no !== undefined ? [i.v.no] : []))), `arp-many|${a.sha}`);
        if (a.spa === a.tpa) {
          const g = this.gratuitous.get(a.sha) ?? new Window();
          this.gratuitous.set(a.sha, g);
          g.push(p.ts, no, 10_000);
          if (g.items.length >= c.gratuitous) this.raise("arp_spoof", "high", p.ts, a.sha, "the whole LAN", `ARP announcement storm from ${a.sha}`, `${a.sha} sent ${g.items.length} unprompted ARP announcements in 10 seconds, the way a tool that poisons every neighbour's table does.`, { announcements: g.items.length }, pickFrames(g.items.flatMap((i) => (i.v !== undefined ? [i.v] : []))), `arp-storm|${a.sha}`);
        }
      }
      return;
    }

    if (p.dns?.service === "llmnr" && p.dns.response && p.dnsQuery) {
      const w = this.llmnr.get(p.src) ?? new Window();
      this.llmnr.set(p.src, w);
      w.push(p.ts, { name: p.dnsQuery, ...(no !== undefined ? { no } : {}) }, 30_000);
      const names = new Set(w.items.map((i) => i.v.name));
      if (names.size >= c.poisonNames) this.raise("name_poisoning", "high", p.ts, p.src, "the local network", `${p.src} answers every name lookup`, `${p.src} replied to ${names.size} different LLMNR name lookups in 30 seconds. A machine only answers for its own name; one that answers for everything is trying to collect Windows logins (Responder).`, { names: names.size, sample: [...names].slice(0, 3).join(", ") }, pickFrames(w.items.flatMap((i) => (i.v.no !== undefined ? [i.v.no] : []))), `llmnr|${p.src}`);
    }
    if (p.nbns?.response) {
      const w = this.nbns.get(p.src) ?? new Window();
      this.nbns.set(p.src, w);
      w.push(p.ts, no, 30_000);
      if (w.items.length >= c.nbnsReplies) this.raise("name_poisoning", "high", p.ts, p.src, "the local network", `${p.src} answers NetBIOS name lookups`, `${p.src} sent ${w.items.length} NetBIOS name replies in 30 seconds. Poisoning tools answer every lookup to capture logins.`, { replies: w.items.length }, pickFrames(w.items.flatMap((i) => (i.v !== undefined ? [i.v] : []))), `nbns|${p.src}`);
    }

    if (p.proto === "tcp" && isSynOnly(p) && LATERAL_PORTS[p.dport] && isPrivate(p.src) && isPrivate(p.dst)) {
      const k = `${p.src}:${p.dport}`;
      const w = this.sweeps.get(k) ?? new Window();
      this.sweeps.set(k, w);
      w.push(p.ts, { dst: p.dst, ...(no !== undefined ? { no } : {}) }, c.sweepMs);
      const hosts = new Set(w.items.map((i) => i.v.dst));
      if (hosts.size >= c.sweepHosts) {
        const svc = LATERAL_PORTS[p.dport];
        this.raise("lateral_sweep", "high", p.ts, p.src, `*:${p.dport}`, `${svc} sweep from ${p.src}`, `${p.src} tried ${svc} (port ${p.dport}) on ${hosts.size} inside machines in ${c.sweepMs / 1000}s. One workstation does not normally reach that many.`, { service: svc, hosts: hosts.size, port: p.dport }, pickFrames(w.items.flatMap((i) => (i.v.no !== undefined ? [i.v.no] : []))), `lateral|${p.src}|${p.dport}`);
      }
    }

    if (p.cred) {
      const k = `${p.src}>${p.dst}:${p.cred.port}|${p.cred.kind}|${p.cred.user}`;
      if (this.seenCred.size >= 5000) this.seenCred.clear();
      if (!this.seenCred.has(k)) {
        this.seenCred.add(k);
        // A service token can sit in the user field, so long names are cut.
        const who = p.cred.user.length > 20 ? `${p.cred.user.slice(0, 3)}...` : p.cred.user;
        const how = p.cred.kind === "http-basic" ? "an HTTP Basic login" : p.cred.kind === "ftp" ? "an FTP login" : "a Telnet login";
        this.raise("cleartext_creds", "high", p.ts, p.src, `${p.dst}:${p.cred.port}`, `Password sent in the clear by ${p.src}`, `${p.src} sent ${how} to ${p.dst}:${p.cred.port} that anyone on the path can read (user ${who}, password ${p.cred.masked}).`, { kind: p.cred.kind, user: who, password: p.cred.masked, port: p.cred.port }, frameOf(p), `cred|${k}`);
      }
    }

    if (p.frag) {
      const k = `${p.src}>${p.dst}`;
      const w = this.frags.get(k) ?? new Window();
      this.frags.set(k, w);
      w.push(p.ts, no, 10_000);
      const dns = p.dport === 53 || p.sport === 53;
      if (w.items.length >= (dns ? c.dnsFrags : c.fragCount)) this.raise("fragment_evasion", "medium", p.ts, p.src, p.dst, `Split packets from ${p.src}`, `${p.src} sent ${w.items.length} fragmented packets to ${p.dst} in 10 seconds${dns ? ", including DNS, which almost never needs it" : ""}. Splitting is used to slip past tools that inspect whole packets.`, { fragments: w.items.length, dns: dns ? "yes" : "no" }, pickFrames(w.items.flatMap((i) => (i.v !== undefined ? [i.v] : []))), `frag|${k}`);
    }
  }

  sweep(now: number) {
    prune(this.claims, now, this.cfg.arpWindowMs);
    prune(this.gratuitous, now, 10_000);
    prune(this.llmnr, now, 30_000);
    prune(this.nbns, now, 30_000);
    prune(this.sweeps, now, this.cfg.sweepMs);
    prune(this.frags, now, 10_000);
    if (this.arp.size > 20_000) this.arp.clear();
  }
}
