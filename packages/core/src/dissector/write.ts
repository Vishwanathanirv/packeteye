import { encodeFrame } from "../pcap";
import type { Packet } from "../types";
import { LINK } from "./l2-l4";

export type WriteOptions = { format?: "pcap" | "pcapng"; link?: number; little?: boolean; nano?: boolean; /** Keep only this many bytes of each frame, the way a capture with a snap length does. */ snap?: number };

/** Re-wraps an Ethernet frame for another link type. */
function forLink(eth: Uint8Array, link: number): Uint8Array {
  if (link === LINK.ETHERNET) return eth;
  const type = [eth[12], eth[13]];
  const ip = eth.subarray(14);
  const wrap = (head: number[]) => {
    const out = new Uint8Array(head.length + ip.length);
    out.set(head);
    out.set(ip, head.length);
    return out;
  };
  if (link === LINK.RAW || link === LINK.RAW_ALT) return wrap([]);
  if (link === LINK.NULL) return wrap([2, 0, 0, 0]); // AF_INET, little-endian host
  if (link === LINK.SLL) return wrap([0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, ...type]);
  if (link === LINK.SLL2) return wrap([...type, 0, 0, 0, 0, 0, 1, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0]);
  throw new Error(`Cannot write link type ${link}`);
}

/** Writes packets as a pcap or pcapng file in any supported link type and byte order. For tests and the lab. */
export function writeCapture(packets: Packet[], opts: WriteOptions = {}): Uint8Array {
  const link = opts.link ?? LINK.ETHERNET;
  const little = opts.little ?? true;
  const frames = packets.map((p) => {
    const f = forLink(encodeFrame(p), link);
    return opts.snap && f.length > opts.snap ? f.subarray(0, opts.snap) : f;
  });
  if (opts.format === "pcapng") {
    const parts: Uint8Array[] = [];
    const block = (type: number, body: Uint8Array) => {
      const pad = (4 - (body.length % 4)) % 4;
      const len = 12 + body.length + pad;
      const b = new Uint8Array(len);
      const v = new DataView(b.buffer);
      v.setUint32(0, type, little);
      v.setUint32(4, len, little);
      b.set(body, 8);
      v.setUint32(len - 4, len, little);
      parts.push(b);
    };
    const shb = new Uint8Array(16);
    const sv = new DataView(shb.buffer);
    sv.setUint32(0, 0x1a2b3c4d, little);
    sv.setUint16(4, 1, little);
    sv.setUint16(6, 0, little);
    sv.setUint32(8, 0xffffffff, little);
    sv.setUint32(12, 0xffffffff, little);
    block(0x0a0d0d0a, shb);
    const idb = new Uint8Array(8);
    const iv = new DataView(idb.buffer);
    iv.setUint16(0, link, little);
    iv.setUint32(4, 65535, little);
    block(1, idb);
    packets.forEach((p, i) => {
      const f = frames[i];
      const body = new Uint8Array(20 + f.length);
      const v = new DataView(body.buffer);
      const us = Math.round(p.ts * 1000);
      v.setUint32(0, 0, little);
      v.setUint32(4, Math.floor(us / 4294967296), little);
      v.setUint32(8, us >>> 0, little);
      v.setUint32(12, f.length, little);
      v.setUint32(16, Math.max(f.length, p.len), little);
      body.set(f, 20);
      block(6, body);
    });
    const out = new Uint8Array(parts.reduce((n, b) => n + b.length, 0));
    let o = 0;
    for (const b of parts) {
      out.set(b, o);
      o += b.length;
    }
    return out;
  }
  const size = 24 + frames.reduce((n, f) => n + 16 + f.length, 0);
  const out = new Uint8Array(size);
  const v = new DataView(out.buffer);
  v.setUint32(0, opts.nano ? 0xa1b23c4d : 0xa1b2c3d4, false);
  if (little) {
    // A little-endian file is the same fields with the magic read the other way round.
    v.setUint32(0, opts.nano ? 0x4d3cb2a1 : 0xd4c3b2a1, false);
  }
  v.setUint16(4, 2, little);
  v.setUint16(6, 4, little);
  v.setUint32(16, 65535, little);
  v.setUint32(20, link, little);
  let off = 24;
  packets.forEach((p, i) => {
    const f = frames[i];
    const sec = Math.floor(p.ts / 1000);
    v.setUint32(off, sec, little);
    v.setUint32(off + 4, opts.nano ? Math.round((p.ts - sec * 1000) * 1e6) : Math.round((p.ts - sec * 1000) * 1000), little);
    v.setUint32(off + 8, f.length, little);
    v.setUint32(off + 12, Math.max(f.length, p.len), little);
    out.set(f, off + 16);
    off += 16 + f.length;
  });
  return out;
}
