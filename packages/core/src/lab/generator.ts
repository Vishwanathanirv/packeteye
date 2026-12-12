import { Rng } from "../rng";
import { buildClientHello, profileById } from "../tls";
import { TCP, type Packet } from "../types";

/**
 * Deterministic synthetic captures. Everything here is made up: the addresses are private or from the
 * ranges set aside for documentation (203.0.113.0/24, 198.51.100.0/24), the names end in example
 * domains, and the logins are invented. Each capture is labelled "Simulated lab capture" wherever it is shown.
 */

export type LabId = "c2-exfil" | "lateral" | "clean";

export type LabCapture = { id: LabId; title: string; summary: string; packets: Packet[]; expect: string[]; forbid: string[] };

const GW = "192.168.1.1";
const GW_MAC = "00:1a:2b:3c:4d:01";
const mac = (host: number) => `00:1a:2b:3c:4d:${host.toString(16).padStart(2, "0")}`;
const enc = (s: string) => new TextEncoder().encode(s);

type Ctx = { r: Rng; out: Packet[]; port: number };

const eph = (c: Ctx) => (c.port = c.port >= 60_999 ? 40_000 : c.port + 1);

function pkt(ts: number, src: string, dst: string, sport: number, dport: number, proto: "tcp" | "udp" | "icmp", extra: Partial<Packet> = {}): Packet {
  const payload = extra.payload?.length ?? extra.payloadLen ?? 0;
  return { ts, src, dst, sport, dport, proto, len: (proto === "tcp" ? 54 : 42) + payload, flags: 0, ttl: src.startsWith("192.168.") ? 64 : 56, payloadLen: payload, ...extra };
}

/** One TCP conversation: handshake, one request and one response (sizes only, or real bytes when given), close. */
function tcp(c: Ctx, ts: number, src: string, dst: string, dport: number, up: number | Uint8Array, down: number | Uint8Array, rttMs = 20, hello?: Uint8Array) {
  const sp = eph(c);
  let seq = 1000 + c.r.int(0, 100_000);
  let rseq = 5000 + c.r.int(0, 100_000);
  const bytes = (v: number | Uint8Array) => (typeof v === "number" ? undefined : v);
  const size = (v: number | Uint8Array) => (typeof v === "number" ? v : v.length);
  const o = c.out;
  o.push(pkt(ts, src, dst, sp, dport, "tcp", { flags: TCP.SYN, seq, ack: 0 }));
  o.push(pkt(ts + rttMs, dst, src, dport, sp, "tcp", { flags: TCP.SYN | TCP.ACK, seq: rseq, ack: seq + 1 }));
  seq++;
  rseq++;
  o.push(pkt(ts + rttMs * 2, src, dst, sp, dport, "tcp", { flags: TCP.ACK, seq, ack: rseq }));
  let t = ts + rttMs * 2 + 1;
  const sendUp = (payload: Uint8Array | number) => {
    // Split large transfers into full-size segments so byte counts add up.
    const total = size(payload);
    const data = bytes(payload);
    for (let off = 0; off < total; off += 1400) {
      const n = Math.min(1400, total - off);
      o.push(pkt(t, src, dst, sp, dport, "tcp", { flags: TCP.ACK | TCP.PSH, seq, ack: rseq, payloadLen: n, len: 54 + n, ...(data ? { payload: data.subarray(off, off + n) } : {}) }));
      seq += n;
      t += total > 100_000 ? 0.4 : 1;
    }
  };
  const sendDown = (payload: Uint8Array | number) => {
    const total = size(payload);
    const data = bytes(payload);
    for (let off = 0; off < total; off += 1400) {
      const n = Math.min(1400, total - off);
      o.push(pkt(t + rttMs, dst, src, dport, sp, "tcp", { flags: TCP.ACK | TCP.PSH, seq: rseq, ack: seq, payloadLen: n, len: 54 + n, ...(data ? { payload: data.subarray(off, off + n) } : {}) }));
      rseq += n;
      t += total > 100_000 ? 0.4 : 1;
    }
  };
  if (hello) {
    o.push(pkt(t, src, dst, sp, dport, "tcp", { flags: TCP.ACK | TCP.PSH, seq, ack: rseq, payloadLen: hello.length, len: 54 + hello.length, payload: hello }));
    seq += hello.length;
    t += 1;
  }
  if (size(up)) sendUp(up);
  if (size(down)) sendDown(down);
  o.push(pkt(t + rttMs * 2, src, dst, sp, dport, "tcp", { flags: TCP.FIN | TCP.ACK, seq, ack: rseq }));
  o.push(pkt(t + rttMs * 3, dst, src, dport, sp, "tcp", { flags: TCP.FIN | TCP.ACK, seq: rseq, ack: seq + 1 }));
  return sp;
}

/** Bytes of a DNS message. `answers` are A records. */
export function dnsBytes(id: number, name: string, opts: { response?: boolean; rcode?: number; answers?: { ip: string; ttl: number }[]; qtype?: number } = {}): Uint8Array {
  const out: number[] = [id >> 8, id & 255, opts.response ? 0x81 : 0x01, (opts.response ? 0x80 : 0) | (opts.rcode ?? 0), 0, 1, 0, opts.answers?.length ?? 0, 0, 0, 0, 0];
  for (const label of name.split(".")) out.push(label.length, ...[...label].map((ch) => ch.charCodeAt(0)));
  out.push(0, 0, opts.qtype ?? 1, 0, 1);
  for (const a of opts.answers ?? []) {
    out.push(0xc0, 0x0c, 0, 1, 0, 1, (a.ttl >>> 24) & 255, (a.ttl >>> 16) & 255, (a.ttl >>> 8) & 255, a.ttl & 255, 0, 4, ...a.ip.split(".").map(Number));
  }
  return new Uint8Array(out);
}

function dns(c: Ctx, ts: number, client: string, name: string, answers: { ip: string; ttl: number }[] | "nx", resolver = GW) {
  const id = c.r.int(1, 65535);
  const sp = eph(c);
  const q = dnsBytes(id, name);
  c.out.push(pkt(ts, client, resolver, sp, 53, "udp", { payload: q, dnsQuery: name }));
  const resp = answers === "nx" ? dnsBytes(id, name, { response: true, rcode: 3 }) : dnsBytes(id, name, { response: true, answers });
  c.out.push(pkt(ts + 8, resolver, client, 53, sp, "udp", { payload: resp, dnsQuery: name }));
}

const SITES: { name: string; ip: string }[] = [
  { name: "www.example.com", ip: "93.184.216.34" },
  { name: "fonts.example.net", ip: "198.51.100.12" },
  { name: "docs.example.org", ip: "198.51.100.40" },
  { name: "api.example.com", ip: "93.184.216.35" },
  { name: "mail.example.org", ip: "198.51.100.77" },
  { name: "cdn.example.net", ip: "198.51.100.90" },
];

/** Ordinary office traffic: lookups, page loads over HTTPS, a file server, NTP. */
function office(c: Ctx, from: number, ms: number, hosts: number[], intensity = 1) {
  const chrome = profileById("chromium")!;
  for (const h of hosts) {
    const ip = `192.168.1.${h}`;
    let t = from + c.r.int(0, 3000);
    while (t < from + ms) {
      const site = c.r.pick(SITES);
      dns(c, t, ip, site.name, [{ ip: site.ip, ttl: 300 }]);
      tcp(c, t + 40, ip, site.ip, 443, c.r.int(400, 1500), c.r.int(3_000, 60_000), 25, buildClientHello(chrome, site.name, c.r.int(1, 1e6)));
      t += c.r.exp(1 / (9000 / intensity)) + 800;
    }
    // A file share now and then.
    for (let t2 = from + c.r.int(5000, 40_000); t2 < from + ms; t2 += c.r.int(60_000, 140_000)) tcp(c, t2, ip, "192.168.1.20", 445, c.r.int(2_000, 20_000), c.r.int(5_000, 80_000), 4);
  }
}

const base32 = (r: Rng, n: number) => Array.from({ length: n }, () => "abcdefghijklmnopqrstuvwxyz234567"[r.int(0, 31)]).join("");

function c2Exfil(seed: number): LabCapture {
  const c: Ctx = { r: new Rng(seed), out: [], port: 40_000 };
  const start = Date.UTC(2026, 0, 12, 9, 0, 0);
  // Long enough for about 27 callbacks: a period is only believable once random timing would rarely look like it.
  const ms = 28 * 60_000;
  office(c, start, ms, [31, 32, 33, 34]);
  // The infected workstation: a 60 second callback with 20% jitter, and one callback in ten lost.
  const victim = "192.168.1.44";
  const c2 = "203.0.113.50";
  const implant = profileById("implant-go")!;
  dns(c, start + 20_000, victim, "updates.example.net", [{ ip: c2, ttl: 300 }]);
  let t = start + 30_000;
  while (t < start + ms - 5_000) {
    if (!c.r.chance(0.1)) tcp(c, t, victim, c2, 443, c.r.int(180, 420), c.r.int(300, 700), 30, buildClientHello(implant, "updates.example.net", c.r.int(1, 1e6)));
    t += 60_000 * (1 + (c.r.next() * 2 - 1) * 0.2);
  }
  // Then 184 lookups with random 48-character labels, about two a second, to a name server the attacker runs.
  let q = start + 6 * 60_000;
  for (let i = 0; i < 184; i++) {
    dns(c, q, victim, `${base32(c.r, 48)}.t.exfil.example.net`, [{ ip: "203.0.113.9", ttl: 1 }], "203.0.113.9");
    q += c.r.int(300, 700);
  }
  // Normal lookups from the same machine, so it does not stand out by silence.
  for (let i = 0; i < 25; i++) dns(c, start + c.r.int(0, ms), victim, c.r.pick(SITES).name, [{ ip: c.r.pick(SITES).ip, ttl: 300 }]);
  return { id: "c2-exfil", title: "Jittered C2 beacon and DNS exfiltration", summary: "A workstation calls an outside server every minute with 20% jitter, then sends data out as 184 random DNS names. Simulated.", packets: c.out.sort((a, b) => a.ts - b.ts), expect: ["beaconing", "dns_tunnel"], forbid: [] };
}

function lateral(seed: number): LabCapture {
  const c: Ctx = { r: new Rng(seed), out: [], port: 40_000 };
  const start = Date.UTC(2026, 0, 12, 13, 0, 0);
  const ms = 6 * 60_000;
  office(c, start, ms, [31, 32, 33, 35]);
  const intruder = "192.168.1.77";
  const imac = "02:00:00:aa:bb:77";
  let t = start + 60_000;
  // 1. A sweep for file shares across the subnet.
  for (let h = 2; h < 62; h++) {
    c.out.push(pkt(t, intruder, `192.168.1.${h}`, eph(c), 445, "tcp", { flags: TCP.SYN, seq: 1 }));
    if (h % 7 === 0) c.out.push(pkt(t + 1, `192.168.1.${h}`, intruder, 445, c.port, "tcp", { flags: TCP.RST | TCP.ACK }));
    t += c.r.int(200, 900);
  }
  // 2. ARP: the real gateway answers a few hosts, then the intruder claims the gateway's address.
  const arp = (ts: number, op: number, sha: string, spa: string, tha: string, tpa: string): Packet => ({ ts, src: spa, dst: tpa, sport: 0, dport: 0, proto: "arp", len: 42, flags: 0, ttl: 0, payloadLen: 0, arp: { op, sha, spa, tha, tpa } });
  for (const h of [20, 31, 44]) c.out.push(arp(start + 20_000 + h * 100, 2, GW_MAC, GW, mac(h), `192.168.1.${h}`));
  for (let i = 0; i < 24; i++) c.out.push(arp(start + 2.5 * 60_000 + i * 1500, 2, imac, GW, mac(20 + (i % 4)), `192.168.1.${20 + (i % 4)}`));
  // 3. A Responder-style tool answers name lookups that nobody should answer.
  for (const [i, name] of ["wpad", "fileshare", "printer-2", "backup-srv", "dc01-old", "hr-share"].entries()) {
    const id = 100 + i;
    const asker = `192.168.1.${31 + (i % 3)}`;
    const sp = eph(c);
    c.out.push(pkt(start + 3 * 60_000 + i * 2500, asker, "224.0.0.252", sp, 5355, "udp", { payload: dnsBytes(id, name), dnsQuery: name }));
    c.out.push(pkt(start + 3 * 60_000 + i * 2500 + 3, intruder, asker, 5355, sp, "udp", { payload: dnsBytes(id, name, { response: true, answers: [{ ip: intruder, ttl: 30 }] }), dnsQuery: name }));
  }
  // 4. A login sent in the clear: a web admin page and an FTP account.
  const basic = btoa("svc-backup:Spring2026-lab");
  tcp(c, start + 4 * 60_000, "192.168.1.31", "192.168.1.20", 80, enc(`GET /admin HTTP/1.1\r\nHost: intranet.lab.example\r\nAuthorization: Basic ${basic}\r\nUser-Agent: Mozilla/5.0\r\n\r\n`), enc("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), 5);
  tcp(c, start + 4.5 * 60_000, "192.168.1.32", "192.168.1.21", 21, enc("USER ops-lab\r\n"), enc("331 Password required\r\n"), 5);
  tcp(c, start + 4.5 * 60_000 + 2000, "192.168.1.32", "192.168.1.21", 21, enc("PASS Winter-2026-lab\r\n"), enc("230 Logged in\r\n"), 5);
  return { id: "lateral", title: "Internal recon, ARP spoof and cleartext logins", summary: "A machine inside sweeps for file shares, poisons the gateway's ARP entry, answers name lookups it should not, and two people send passwords in the clear. Simulated.", packets: c.out.sort((a, b) => a.ts - b.ts), expect: ["lateral_sweep", "arp_spoof", "name_poisoning", "cleartext_creds"], forbid: [] };
}

function clean(seed: number): LabCapture {
  const c: Ctx = { r: new Rng(seed), out: [], port: 40_000 };
  const start = Date.UTC(2026, 0, 12, 10, 0, 0);
  const ms = 12 * 60_000;
  office(c, start, ms, [31, 32, 33, 34, 35, 36], 1);
  const chrome = profileById("chromium")!;
  // Push notification keep-alives: periodic on purpose. Not a beacon.
  const pushes = [
    { host: "192.168.1.31", name: "courier.push.apple.com", ip: "17.57.144.10", port: 5223, every: 30_000 },
    { host: "192.168.1.32", name: "mtalk.google.com", ip: "142.250.150.188", port: 5228, every: 60_000 },
    { host: "192.168.1.33", name: "settings-win.data.microsoft.com", ip: "20.42.65.90", port: 443, every: 45_000 },
  ];
  for (const p of pushes) {
    dns(c, start + 5_000, p.host, p.name, [{ ip: p.ip, ttl: 60 }]);
    for (let t = start + 10_000; t < start + ms; t += p.every * (1 + (c.r.next() * 2 - 1) * 0.04)) tcp(c, t, p.host, p.ip, p.port, c.r.int(60, 200), c.r.int(60, 200), 30, buildClientHello(chrome, p.name, c.r.int(1, 1e6)));
  }
  // Video: a segment every eight seconds, 1.5 MB each, from a CDN whose address rotates with a short lifetime.
  const cdn = ["151.101.1.69", "151.101.65.69", "151.101.129.69", "151.101.193.69"];
  dns(c, start + 20_000, "192.168.1.34", "video-edge.cdn-example.net", cdn.map((ip) => ({ ip, ttl: 20 })));
  for (let i = 0; i < 50; i++) tcp(c, start + 30_000 + i * 8000, "192.168.1.34", cdn[i % 4], 443, 600, 300_000, 12, buildClientHello(chrome, "video-edge.cdn-example.net", i + 1));
  // QUIC streams and local discovery chatter.
  for (let i = 0; i < 200; i++) {
    const t = start + c.r.int(0, ms);
    const host = `192.168.1.${c.r.int(31, 36)}`;
    const sp = eph(c);
    const quic = new Uint8Array(1200);
    quic[0] = 0xc3;
    quic.set([0, 0, 0, 1], 1);
    c.out.push(pkt(t, host, "151.101.1.69", sp, 443, "udp", { payload: quic, payloadLen: 1200 }));
    c.out.push(pkt(t + 15, "151.101.1.69", host, 443, sp, "udp", { payload: quic, payloadLen: 1200 }));
  }
  for (let t = start; t < start + ms; t += 20_000) {
    for (const h of [31, 33, 35]) {
      const host = `192.168.1.${h}`;
      const id = c.r.int(1, 65535);
      c.out.push(pkt(t + h * 40, host, "224.0.0.251", 5353, 5353, "udp", { payload: dnsBytes(id, `_airplay._tcp.local`), dnsQuery: "_airplay._tcp.local" }));
      c.out.push(pkt(t + h * 40 + 4, host, "224.0.0.251", 5353, 5353, "udp", { payload: dnsBytes(id, `host-${h}.local`, { response: true, answers: [{ ip: host, ttl: 120 }] }), dnsQuery: `host-${h}.local` }));
    }
  }
  // Ping from the router, the way ping really pads it.
  for (let i = 0; i < 20; i++) {
    const pad = new Uint8Array(56);
    for (let k = 0; k < 8; k++) pad[k] = (i * 7 + k) & 255;
    for (let k = 8; k < 56; k++) pad[k] = 0x10 + (k - 8);
    c.out.push(pkt(start + i * 30_000, GW, "192.168.1.31", 0, 0, "icmp", { payload: pad, payloadLen: 56, icmp: { type: 8, code: 0, entropy: 5, standard: true } }));
  }
  return { id: "clean", title: "Clean office and cloud noise", summary: "HTTPS and QUIC from a CDN, push keep-alives, mDNS and ordinary pings. Nothing should be reported. Simulated.", packets: c.out.sort((a, b) => a.ts - b.ts), expect: [], forbid: ["beaconing", "dns_tunnel", "dga", "fast_flux", "arp_spoof", "name_poisoning", "lateral_sweep", "cleartext_creds", "icmp_tunnel", "port_scan", "brute_force"] };
}

export const LAB_IDS: LabId[] = ["c2-exfil", "lateral", "clean"];

/** How a lab capture is written to a file: frames cut to 600 bytes, as a capture with a snap length would be. The full TLS hello still fits. */
export const LAB_SNAP = 600;

/** Builds one lab capture. The same seed always gives the same packets. */
export function labCapture(id: LabId, seed = 7): LabCapture {
  return id === "c2-exfil" ? c2Exfil(seed) : id === "lateral" ? lateral(seed) : clean(seed);
}
