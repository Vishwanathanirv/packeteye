import type { Packet } from "../types";
import { decodeFrame, SUPPORTED_LINKS } from "./l2-l4";
import { CaptureError, MAX_FRAME, readPcapng } from "./pcapng";

export { CaptureError } from "./pcapng";
export { decodeFrame, LINK, SUPPORTED_LINKS } from "./l2-l4";
export * from "./l7";

export type Capture = {
  format: "pcap" | "pcapng";
  packets: Packet[];
  /** Frames seen that were not IP or ARP, or on a link type this tool does not read. */
  skipped: number;
  links: number[];
  /** Set when the file is damaged or hostile. Packets read before that point are still returned. */
  error?: CaptureError;
};

export type ReadOptions = { maxPackets?: number };

/** Walks a classic pcap, handing each frame to `sink`. Same guards as pcapng: strict advance, bounded records. */
function readClassic(data: Uint8Array, sink: (frame: Uint8Array, link: number, ts: number, wireLen: number, off: number) => void, maxFrames: number): { frames: number; links: number[]; error?: CaptureError } {
  if (data.length < 24) return { frames: 0, links: [], error: new CaptureError("not-a-capture", 0, "The file is shorter than a pcap header.") };
  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const magic = v.getUint32(0, false);
  const table: Record<number, { little: boolean; nano: boolean }> = { 0xa1b2c3d4: { little: false, nano: false }, 0xd4c3b2a1: { little: true, nano: false }, 0xa1b23c4d: { little: false, nano: true }, 0x4d3cb2a1: { little: true, nano: true } };
  const h = table[magic];
  if (!h) return { frames: 0, links: [], error: new CaptureError("not-a-capture", 0, "This is not a pcap or pcapng file.") };
  const linkType = v.getUint32(20, h.little);
  let off = 24;
  let frames = 0;
  while (off + 16 <= data.length) {
    const sec = v.getUint32(off, h.little);
    const frac = v.getUint32(off + 4, h.little);
    const incl = v.getUint32(off + 8, h.little);
    const orig = v.getUint32(off + 12, h.little);
    if (incl > MAX_FRAME) return { frames, links: [linkType], error: new CaptureError("bad-record", off, "A record claims an impossible size.") };
    if (off + 16 + incl > data.length) return { frames, links: [linkType], error: new CaptureError("block-truncated", off, "The last record runs past the end of the file.") };
    if (frames >= maxFrames) return { frames, links: [linkType], error: new CaptureError("too-many-packets", off, "The capture holds more packets than this tool will load.") };
    sink(data.subarray(off + 16, off + 16 + incl), linkType, sec * 1000 + (h.nano ? frac / 1e6 : frac / 1e3), orig, off + 16);
    frames++;
    off += 16 + incl;
  }
  if (off < data.length) return { frames, links: [linkType], error: new CaptureError("block-truncated", off, "The file ends in the middle of a record.") };
  return { frames, links: [linkType] };
}

/** Calls `each` for every raw frame of a capture. Used to re-read frames for the hex and stream views. */
export function forEachFrame(data: Uint8Array, each: (frame: Uint8Array, link: number, ts: number, wireLen: number, off: number, no: number) => void, maxFrames = Infinity): { format: "pcap" | "pcapng"; frames: number; links: number[]; error?: CaptureError } {
  const ng = data.length >= 4 && data[0] === 0x0a && data[1] === 0x0d && data[2] === 0x0d && data[3] === 0x0a;
  let no = 0;
  const sink = (f: Uint8Array, l: number, t: number, w: number, o: number) => each(f, l, t, w, o, ++no);
  if (ng) {
    const r = readPcapng(data, sink, maxFrames);
    return { format: "pcapng", frames: r.frames, links: r.links, ...(r.error ? { error: r.error } : {}) };
  }
  const r = readClassic(data, sink, maxFrames);
  return { format: "pcap", frames: r.frames, links: r.links, ...(r.error ? { error: r.error } : {}) };
}

/** Reads a whole capture (pcap or pcapng) into packets. Never throws: damage is reported in `error`. */
export function readCapture(data: Uint8Array, opts: ReadOptions = {}): Capture {
  const packets: Packet[] = [];
  let skipped = 0;
  const r = forEachFrame(
    data,
    (frame, link, ts, wire, off, no) => {
      const p = SUPPORTED_LINKS.includes(link) ? decodeFrame(frame, link, ts, wire, { no, off, caplen: frame.length }) : null;
      if (p) packets.push(p);
      else skipped++;
    },
    opts.maxPackets ?? Infinity,
  );
  return { format: r.format, packets, skipped, links: r.links, ...(r.error ? { error: r.error } : {}) };
}
