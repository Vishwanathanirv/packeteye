import { TCP, type Flow, type Packet } from "./types";

/**
 * Bidirectional flow table (like NetFlow/IPFIX). The initiator of a flow is whoever sent the first
 * packet. Flows end on FIN/RST, after an idle timeout, or after an active timeout for long sessions.
 */
export class FlowTable {
  private flows = new Map<string, Flow>();
  private seq = 0;
  /** Flows evicted early because the table was full (e.g. under a spoofed-source flood). */
  evicted = 0;
  constructor(private onClose: (f: Flow) => void, private idleMs = 30_000, private activeMs = 120_000, private maxFlows = 250_000) {}

  get active() {
    return this.flows.size;
  }

  private key(p: Packet, reverse = false) {
    return reverse ? `${p.proto}|${p.dst}:${p.dport}|${p.src}:${p.sport}` : `${p.proto}|${p.src}:${p.sport}|${p.dst}:${p.dport}`;
  }

  add(p: Packet): Flow {
    let f = this.flows.get(this.key(p));
    let forward = true;
    if (!f) {
      f = this.flows.get(this.key(p, true));
      forward = !f;
    }
    if (!f) {
      f = {
        id: `f${(this.seq++).toString(36)}`,
        src: p.src,
        dst: p.dst,
        sport: p.sport,
        dport: p.dport,
        proto: p.proto,
        start: p.ts,
        last: p.ts,
        packets: 0,
        bytes: 0,
        fwdPackets: 0,
        bwdPackets: 0,
        fwdBytes: 0,
        bwdBytes: 0,
        syn: 0,
        synAck: 0,
        ack: 0,
        rst: 0,
        fin: 0,
        established: false,
      };
      if (this.flows.size >= this.maxFlows) {
        // Bounded memory: evict the oldest flow (Map keeps insertion order) instead of growing without limit.
        const [oldKey, oldest] = this.flows.entries().next().value!;
        this.flows.delete(oldKey);
        this.evicted++;
        this.onClose(oldest);
      }
      this.flows.set(this.key(p), f);
      forward = true;
    }
    const gap = p.ts - f.last;
    if (f.packets > 0 && gap >= 0) {
      f.gapN = (f.gapN ?? 0) + 1;
      f.gapSum = (f.gapSum ?? 0) + gap;
      f.gapSum2 = (f.gapSum2 ?? 0) + gap * gap;
    }
    f.szSum2 = (f.szSum2 ?? 0) + p.len * p.len;
    if (p.no !== undefined) {
      if (!f.nos) f.nos = [];
      if (f.nos.length < 4) f.nos.push(p.no);
      f.lastNo = p.no;
    }
    f.last = Math.max(f.last, p.ts);
    f.packets++;
    f.bytes += p.len;
    if (forward) {
      f.fwdPackets++;
      f.fwdBytes += p.len;
    } else {
      f.bwdPackets++;
      f.bwdBytes += p.len;
    }
    if (p.proto === "tcp") {
      const syn = (p.flags & TCP.SYN) !== 0;
      const ack = (p.flags & TCP.ACK) !== 0;
      if (syn && !ack) f.syn++;
      if (syn && ack) f.synAck++;
      if (ack && !syn) {
        f.ack++;
        if (f.synAck > 0 && forward) f.established = true;
      }
      if (p.flags & TCP.RST) f.rst++;
      if (p.flags & TCP.FIN) f.fin++;
      if (p.flags & TCP.RST || f.fin >= 2) this.close(f);
    }
    return f;
  }

  private close(f: Flow) {
    // Flows are stored only under their initiator's key, so closing is O(1).
    this.flows.delete(`${f.proto}|${f.src}:${f.sport}|${f.dst}:${f.dport}`);
    this.onClose(f);
  }

  /** Expires idle and long-running flows; call periodically with the current time. */
  sweep(now: number) {
    for (const [k, f] of this.flows) {
      if (now - f.last > this.idleMs || now - f.start > this.activeMs) {
        this.flows.delete(k);
        this.onClose(f);
      }
    }
  }

  flush() {
    for (const [k, f] of this.flows) {
      this.flows.delete(k);
      this.onClose(f);
    }
  }
}

/** Numeric features of a finished flow for the anomaly model. */
export const FLOW_FEATURES = ["log_bytes", "log_packets", "log_duration_ms", "bytes_per_packet", "fwd_ratio", "syn_ratio", "rst_ratio", "is_established", "dport_class", "is_udp", "packet_size_spread", "timing_unevenness", "up_down_balance", "packet_rate"] as const;

/** Plain names for the features, for the explanation bars. */
export const FEATURE_LABELS: Record<(typeof FLOW_FEATURES)[number], string> = {
  log_bytes: "total bytes",
  log_packets: "packet count",
  log_duration_ms: "how long it lasted",
  bytes_per_packet: "average packet size",
  fwd_ratio: "share sent by the caller",
  syn_ratio: "share of connection-start packets",
  rst_ratio: "share of resets",
  is_established: "completed handshake",
  dport_class: "how unusual the port is",
  is_udp: "UDP instead of TCP",
  packet_size_spread: "spread of packet sizes",
  timing_unevenness: "unevenness of packet timing",
  up_down_balance: "upload versus download",
  packet_rate: "packets per second",
};

export function flowVector(f: Flow): number[] {
  const dur = Math.max(0, f.last - f.start);
  const well = [22, 25, 53, 80, 123, 443, 445, 3389, 993, 587];
  return [
    Math.log1p(f.bytes),
    Math.log1p(f.packets),
    Math.log1p(dur),
    f.bytes / Math.max(1, f.packets),
    f.fwdBytes / Math.max(1, f.bytes),
    f.syn / Math.max(1, f.packets),
    f.rst / Math.max(1, f.packets),
    f.established ? 1 : 0,
    well.includes(f.dport) ? 0 : f.dport < 1024 ? 1 : f.dport < 49152 ? 2 : 3,
    f.proto === "udp" ? 1 : 0,
    Math.log1p(Math.sqrt(Math.max(0, (f.szSum2 ?? 0) / Math.max(1, f.packets) - (f.bytes / Math.max(1, f.packets)) ** 2))),
    f.gapN ? Math.sqrt(Math.max(0, f.gapSum2! / f.gapN - (f.gapSum! / f.gapN) ** 2)) / Math.max(1, f.gapSum! / f.gapN) : 0,
    Math.log1p(f.fwdBytes) - Math.log1p(f.bwdBytes),
    Math.log1p((f.packets * 1000) / Math.max(1, dur)),
  ];
}
