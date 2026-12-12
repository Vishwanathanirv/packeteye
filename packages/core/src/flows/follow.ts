import { maskPayload } from "../explainer/mask";
import { TCP, type Packet } from "../types";
import { StreamReassembler } from "./stream";

/** The bytes a packet carries above TCP or UDP, read back from the capture file. */
export function payloadOf(data: Uint8Array, p: Packet): Uint8Array {
  if (p.off === undefined || p.poff === undefined || p.caplen === undefined) return new Uint8Array(0);
  const start = p.off + p.poff;
  const end = Math.min(p.off + p.caplen, start + p.payloadLen, data.length);
  return start >= end ? new Uint8Array(0) : data.subarray(start, end);
}

/** The whole frame as captured, for the hex view. */
export function frameBytes(data: Uint8Array, p: Packet): Uint8Array {
  if (p.off === undefined || p.caplen === undefined) return new Uint8Array(0);
  return data.subarray(p.off, Math.min(p.off + p.caplen, data.length));
}

const same = (a: Packet, b: Packet) => a.proto === b.proto && ((a.src === b.src && a.dst === b.dst && a.sport === b.sport && a.dport === b.dport) || (a.src === b.dst && a.dst === b.src && a.sport === b.dport && a.dport === b.sport));

export type Followed = {
  proto: "tcp" | "udp" | "icmp" | "arp";
  /** The side that sent the first packet is "client". */
  client: string;
  server: string;
  packets: number;
  /** Frame numbers of the packets in this conversation. */
  frames: number[];
  chunks: { dir: "client" | "server"; text: string; bytes: Uint8Array; frame: number; ts: number }[];
  gaps: number;
  duplicates: number;
  truncated: boolean;
};

/**
 * The conversation that frame `no` belongs to, with each side's bytes in order. TCP segments are put
 * back in sequence order and repeats are dropped; each direction keeps at most `maxBytes` (64 KB).
 * Logins and cookies are masked unless `reveal` is set.
 */
export function followStream(data: Uint8Array, packets: Packet[], no: number, opts: { maxBytes?: number; reveal?: boolean } = {}): Followed | null {
  const pivot = packets.find((p) => p.no === no);
  if (!pivot) return null;
  const maxBytes = opts.maxBytes ?? 65_536;
  const conv = packets.filter((p) => same(p, pivot));
  const first = conv[0];
  const client = `${first.src}:${first.sport}`;
  const server = `${first.dst}:${first.dport}`;
  const out: Followed = { proto: pivot.proto, client, server, packets: conv.length, frames: conv.map((p) => p.no!).filter(Boolean), chunks: [], gaps: 0, duplicates: 0, truncated: false };
  const show = (b: Uint8Array) => (opts.reveal ? b : maskPayload(b));
  const text = (b: Uint8Array) => Array.from(b, (c) => (c === 10 || c === 13 || c === 9 || (c >= 32 && c < 127) ? String.fromCharCode(c) : ".")).join("");
  if (pivot.proto === "tcp") {
    const r = new StreamReassembler(maxBytes);
    const at = new Map<number, number>();
    for (const p of conv) {
      const dir: 0 | 1 = p.src === first.src && p.sport === first.sport ? 0 : 1;
      const syn = ((p.flags & TCP.SYN) !== 0) && p.seq !== undefined;
      if (p.seq === undefined) continue;
      const bytes = payloadOf(data, p);
      r.add(dir, p.seq, bytes, p.ts, syn);
      if (bytes.length) at.set(p.seq, p.no ?? 0);
    }
    for (const c of r.conversation()) {
      const b = show(c.data);
      out.chunks.push({ dir: c.dir === 0 ? "client" : "server", text: text(b), bytes: b, frame: 0, ts: c.ts });
    }
    out.gaps = r.stream(0).gaps.length + r.stream(1).gaps.length;
    out.duplicates = r.duplicates;
    out.truncated = r.truncated[0] || r.truncated[1];
    // Name the first frame of each chunk by timestamp, so the viewer can link back to it.
    for (const ch of out.chunks) ch.frame = conv.find((p) => p.ts >= ch.ts && p.payloadLen > 0)?.no ?? out.frames[0];
  } else {
    let total = 0;
    for (const p of conv) {
      const b = payloadOf(data, p);
      if (!b.length) continue;
      if (total + b.length > maxBytes * 2) {
        out.truncated = true;
        break;
      }
      total += b.length;
      const m = show(b);
      out.chunks.push({ dir: p.src === first.src && p.sport === first.sport ? "client" : "server", text: text(m), bytes: m, frame: p.no ?? 0, ts: p.ts });
    }
  }
  return out;
}

/** A classic hex dump: offset, 16 bytes in hex, then the printable characters. */
export function hexDump(b: Uint8Array, mask = true, width = 16): { offset: number; hex: string[]; ascii: string }[] {
  const bytes = mask ? maskPayload(b) : b;
  const rows: { offset: number; hex: string[]; ascii: string }[] = [];
  for (let o = 0; o < bytes.length; o += width) {
    const row = bytes.subarray(o, o + width);
    rows.push({ offset: o, hex: Array.from(row, (c) => c.toString(16).padStart(2, "0")), ascii: Array.from(row, (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : ".")).join("") });
  }
  return rows;
}
