import { CaptureError, SUPPORTED_LINKS, Sensor, decodeFrame, followStream, forEachFrame, frameBytes, hexDump, labCapture, LAB_SNAP, parseConfigFile, tlsInventory, trainBaseline, writeCapture, type Alert, type BaselineModel, type LabId, type Packet, type Suppress, DEFAULT_CONFIG } from "@packeteye/core";
import { CAPTURE_DEDUP_MS, LIMITS, type Edge, type FrameView, type Node, type Progress, type Refusal, type Summary } from "./types";

/**
 * Reads a capture on its own thread. Nothing here talks to a network: the file is read from the
 * File handed in (or built from a lab seed), decoded, scored, and kept in memory so the hex and
 * stream views can read bytes back on request. Cancel works by ending this worker.
 */

let model: BaselineModel | null = null;
let data: Uint8Array = new Uint8Array(0);
let packets: Packet[] = [];

const post = (m: unknown, transfer: Transferable[] = []) => (self as unknown as Worker).postMessage(m, transfer);
const progress = (p: Progress) => post({ progress: p });

const internal = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|fc|fd)/i.test(ip);

function warm() {
  if (!model) model = trainBaseline({ seed: 99, minutes: 8 });
  return model;
}

function analyse(bytes: Uint8Array, name: string, lab: boolean, configText: string): Summary | Refusal {
  if (bytes.length > LIMITS.hardBytes) return { refused: true, reason: `This file is ${(bytes.length / 1048576).toFixed(0)} MB. The browser limit is ${LIMITS.hardBytes / 1048576} MB. Split it with: editcap -c 250000 in.pcap out.pcap` };
  // Count first, before anything is stored, so a huge capture is refused cheaply.
  const count = forEachFrame(bytes, () => undefined, LIMITS.hardPackets + 1);
  if (count.error && count.error.code !== "too-many-packets") return { refused: true, reason: count.error.message };
  if (count.frames > LIMITS.hardPackets) return { refused: true, reason: `This capture has more than ${LIMITS.hardPackets.toLocaleString("en-IN")} packets, which is more than the browser can hold. Split it with: editcap -c 250000 in.pcap out.pcap` };

  progress({ phase: "training", packetsParsed: 0, flowsBuilt: 0, total: count.frames });
  const m = warm();
  const cfg = configText.trim() ? parseConfigFile(configText) : { suppress: { domains: [], types: [] } as Suppress, errors: [] as string[] };

  const alerts = new Map<string, Alert>();
  const sensor = new Sensor({ config: { ...DEFAULT_CONFIG, dedupMs: CAPTURE_DEDUP_MS, suppress: cfg.suppress }, model: m, onAlert: (a) => alerts.set(a.id, { ...a }) });
  data = bytes;
  packets = [];
  let skipped = 0;
  let first = Infinity;
  let last = 0;
  let tick = 0;
  let nextReport = 10_000;
  const edges = new Map<string, Edge>();
  const portsSeen = new Map<string, Map<number, number>>();
  const dnsAsked = new Map<string, number>();
  const stamps: number[] = [];

  const res = forEachFrame(bytes, (frame, link, ts, wire, off, no) => {
    const p = SUPPORTED_LINKS.includes(link) ? decodeFrame(frame, link, ts, wire, { no, off, caplen: frame.length }) : null;
    if (!p) {
      skipped++;
      return;
    }
    packets.push(p);
    first = Math.min(first, p.ts);
    last = Math.max(last, p.ts);
    stamps.push(p.ts);
    sensor.ingest(p);
    if (p.ts - tick > 1000) {
      sensor.tick(p.ts);
      tick = p.ts;
    }
    if (edges.size < 20_000 || edges.has(`${p.src}>${p.dst}`)) {
      const k = `${p.src}>${p.dst}`;
      let e = edges.get(k);
      if (!e) edges.set(k, (e = { src: p.src, dst: p.dst, bytes: 0, packets: 0, ports: [], first: p.ts, last: p.ts }));
      e.bytes += p.len;
      e.packets++;
      e.last = p.ts;
      if (p.proto !== "arp" && p.dport) {
        let pm = portsSeen.get(k);
        if (!pm) portsSeen.set(k, (pm = new Map()));
        if (pm.size < 40) pm.set(p.dport, (pm.get(p.dport) ?? 0) + 1);
      }
    }
    if (p.dport === 53 && p.dnsQuery) dnsAsked.set(p.dst, (dnsAsked.get(p.dst) ?? 0) + 1);
    if (packets.length >= nextReport) {
      nextReport += 10_000;
      progress({ phase: "dissecting", packetsParsed: packets.length, flowsBuilt: sensor.stats(p.ts).flows, total: count.frames });
    }
  });
  progress({ phase: "scoring", packetsParsed: packets.length, flowsBuilt: 0, total: count.frames });
  sensor.flows.flush();
  sensor.tick(last + 1000);
  if (res.error && res.error.code === "too-many-packets") return { refused: true, reason: res.error.message };

  const stats = sensor.stats(last || Date.now());
  const timeline = bin(stamps, [...alerts.values()], first, last, packets.length > LIMITS.warnPackets);
  for (const [k, pm] of portsSeen) edges.get(k)!.ports = [...pm.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([port]) => port);
  const resolvers = new Set([...dnsAsked.entries()].filter(([, n]) => n >= 5).map(([ip]) => ip));
  const alertIps = new Set([...alerts.values()].flatMap((a) => [a.src.replace(/:\d+$/, ""), a.dst.replace(/:\d+$/, "")]));
  const kept = [...edges.values()].sort((a, b) => b.bytes - a.bytes);
  const shown = [...kept.slice(0, 120), ...kept.slice(120).filter((e) => alertIps.has(e.src) || alertIps.has(e.dst)).slice(0, 80)];
  const tally = new Map<string, number>();
  for (const e of shown) {
    tally.set(e.src, (tally.get(e.src) ?? 0) + e.bytes);
    tally.set(e.dst, (tally.get(e.dst) ?? 0) + e.bytes);
  }
  const nodes: Node[] = [...tally.entries()].map(([ip, b]) => ({ ip, bytes: b, internal: internal(ip), role: !internal(ip) ? "external" : resolvers.has(ip) || /\.(1|254)$/.test(ip) ? "gateway" : "host" }));

  const size = bytes.length > LIMITS.warnBytes || packets.length > LIMITS.warnPackets;
  const out: Summary = {
    file: name,
    lab,
    format: res.format,
    packets: packets.length,
    skipped,
    flows: stats.flows,
    bytes: stats.bytes,
    start: first === Infinity ? 0 : first,
    end: last,
    durationSec: packets.length ? +((last - first) / 1000).toFixed(1) : 0,
    protocols: stats.protocols,
    topPorts: stats.topPorts,
    alerts: [...alerts.values()].sort((a, b) => a.firstSeen - b.firstSeen),
    nodes,
    edges: shown,
    timeline: timeline.bins,
    downsampled: timeline.downsampled,
    warn: size ? `Large capture: the timeline is thinned out. Alerts and totals use every packet.` : res.error ? `Read stopped early: ${res.error.message} What was read before that is shown.` : null,
    suppressed: sensor.engine.suppressed,
    configErrors: cfg.errors,
    suppress: cfg.suppress,
    tls: tlsInventory(sensor.engine).map((c) => ({ ja4: c.ja4, hosts: c.hosts, snis: c.snis.slice(0, 4), connections: c.connections })),
  };
  return out;
}

/** Packets per bin, and the alerts that start in each bin. Thinned to a fixed number of bins so a huge capture stays light. */
function bin(stamps: number[], alerts: Alert[], first: number, last: number, big: boolean) {
  const n = LIMITS.timelineBins;
  const span = Math.max(1, last - first);
  const bins = Array.from({ length: n }, (_, i) => ({ t0: first + (span * i) / n, t1: first + (span * (i + 1)) / n, packets: 0, alerts: 0 }));
  const at = (t: number) => Math.min(n - 1, Math.max(0, Math.floor(((t - first) / span) * n)));
  for (const t of stamps) bins[at(t)].packets++;
  for (const a of alerts) bins[at(a.firstSeen)].alerts++;
  return { bins: first === Infinity ? [] : bins, downsampled: big };
}

const view = (no: number, mask: boolean): FrameView | null => {
  const p = packets.find((x) => x.no === no);
  if (!p) return null;
  const bytes = frameBytes(data, p);
  return { no, ts: p.ts, proto: p.proto, src: p.src, dst: p.dst, sport: p.sport, dport: p.dport, length: p.len, captured: bytes.length, rows: hexDump(bytes, mask), payloadAt: p.poff ?? null };
};

type Req =
  | { id: number; op: "warm" }
  | { id: number; op: "open"; file: File; config: string }
  | { id: number; op: "lab"; lab: LabId; config: string }
  | { id: number; op: "frame"; no: number; mask: boolean }
  | { id: number; op: "follow"; no: number; reveal: boolean }
  | { id: number; op: "bytes" };

self.onmessage = async (e: MessageEvent<Req>) => {
  const r = e.data;
  try {
    if (r.op === "warm") {
      warm();
      post({ id: r.id, result: true });
    } else if (r.op === "open") {
      if (r.file.size > LIMITS.hardBytes) {
        post({ id: r.id, result: { refused: true, reason: `This file is ${(r.file.size / 1048576).toFixed(0)} MB. The browser limit is ${LIMITS.hardBytes / 1048576} MB. Split it with: editcap -c 250000 in.pcap out.pcap` } });
        return;
      }
      // Let go of the last capture before reading the next, so two never sit in memory together.
      data = new Uint8Array(0);
      packets = [];
      progress({ phase: "reading", packetsParsed: 0, flowsBuilt: 0 });
      const bytes = new Uint8Array(await r.file.arrayBuffer());
      post({ id: r.id, result: analyse(bytes, r.file.name, false, r.config) });
    } else if (r.op === "lab") {
      data = new Uint8Array(0);
      packets = [];
      const cap = labCapture(r.lab);
      post({ id: r.id, result: analyse(writeCapture(cap.packets, { format: "pcap", snap: LAB_SNAP }), `${cap.title} (simulated lab capture)`, true, r.config) });
    } else if (r.op === "frame") post({ id: r.id, result: view(r.no, r.mask) });
    else if (r.op === "follow") post({ id: r.id, result: followStream(data, packets, r.no, { reveal: r.reveal }) });
    else if (r.op === "bytes") {
      const copy = data.slice();
      post({ id: r.id, result: copy.buffer }, [copy.buffer]);
    }
  } catch (err) {
    post({ id: r.id, error: err instanceof CaptureError ? err.message : (err as Error).message });
  }
};

