/** A capture file that cannot be read further. Always carries where it stopped, so a caller can say so. */
export class CaptureError extends Error {
  constructor(public code: "not-a-capture" | "block-too-short" | "block-too-long" | "block-unaligned" | "block-truncated" | "bad-byte-order" | "bad-record" | "too-many-packets", public offset: number, message: string) {
    super(message);
    this.name = "CaptureError";
  }
}

export type FrameSink = (frame: Uint8Array, link: number, ts: number, wireLen: number, off: number) => void;

/** Largest block or frame accepted. A block that claims more is hostile or damaged. */
export const MAX_BLOCK = 16 * 1024 * 1024;
export const MAX_FRAME = 262_144;

/**
 * Reads a pcapng file block by block. Every block must be at least 12 bytes, a multiple of 4, and fit
 * inside the file, so the read offset always moves forward and the loop always ends. Frames already
 * read are kept when a later block is bad: the error is returned, not thrown.
 */
export function readPcapng(data: Uint8Array, sink: FrameSink, maxFrames = Infinity): { frames: number; skipped: number; error?: CaptureError; links: number[] } {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const links = new Set<number>();
  let off = 0;
  let frames = 0;
  let skipped = 0;
  let little = true;
  let ifaces: { link: number; unit: number }[] = [];
  const fail = (code: ConstructorParameters<typeof CaptureError>[0], msg: string) => ({ frames, skipped, links: [...links], error: new CaptureError(code, off, msg) });

  while (off < data.length) {
    if (data.length - off < 12) return fail("block-truncated", "The file ends in the middle of a block.");
    const type = view.getUint32(off, true);
    // The section header tells the byte order of its section; read its type in either order.
    if (type === 0x0a0d0d0a) {
      if (data.length - off < 28) return fail("block-truncated", "The section header is cut short.");
      const bom = view.getUint32(off + 8, true);
      if (bom === 0x1a2b3c4d) little = true;
      else if (bom === 0x4d3c2b1a) little = false;
      else return fail("bad-byte-order", "The section header has no valid byte-order mark.");
      ifaces = [];
    } else if (off === 0) return fail("not-a-capture", "This is not a pcapng file.");
    const btype = view.getUint32(off, little);
    const len = view.getUint32(off + 4, little);
    if (len < 12) return fail("block-too-short", `A block says it is ${len} bytes long; the smallest possible is 12.`);
    if (len > MAX_BLOCK) return fail("block-too-long", `A block says it is ${len} bytes long.`);
    if (len % 4 !== 0) return fail("block-unaligned", "A block length is not a multiple of 4.");
    if (off + len > data.length) return fail("block-truncated", "The last block runs past the end of the file.");
    if (view.getUint32(off + len - 4, little) !== len) return fail("block-too-short", "A block's two length fields disagree.");

    const body = off + 8;
    const bodyEnd = off + len - 4;
    if (btype === 1) {
      if (bodyEnd - body < 8) return fail("block-too-short", "An interface block is cut short.");
      const linkType = view.getUint16(body, little);
      let unit = 1e-6; // seconds per tick: microseconds unless the interface says otherwise
      let p = body + 8;
      while (p + 4 <= bodyEnd) {
        const code = view.getUint16(p, little);
        const olen = view.getUint16(p + 2, little);
        if (code === 0) break;
        if (code === 9 && olen >= 1 && p + 4 < bodyEnd) {
          const r = data[p + 4];
          unit = r & 0x80 ? 1 / Math.pow(2, r & 0x7f) : 1 / Math.pow(10, r);
        }
        p += 4 + ((olen + 3) & ~3);
      }
      ifaces.push({ link: linkType, unit });
      links.add(linkType);
    } else if (btype === 6) {
      if (bodyEnd - body < 20) return fail("block-too-short", "A packet block is cut short.");
      const id = view.getUint32(body, little);
      const hi = view.getUint32(body + 4, little);
      const lo = view.getUint32(body + 8, little);
      const cap = view.getUint32(body + 12, little);
      const orig = view.getUint32(body + 16, little);
      const f = body + 20;
      if (cap > MAX_FRAME || f + cap > bodyEnd) return fail("bad-record", "A packet block claims more bytes than it holds.");
      const iface = ifaces[id];
      if (!iface) skipped++;
      else {
        if (frames >= maxFrames) return fail("too-many-packets", "The capture holds more packets than this tool will load.");
        const ticks = hi * 4294967296 + lo; // seconds * 1/unit
        const ms = ticks * iface.unit * 1000;
        // A hostile timestamp must not leave the range a Date can hold.
        sink(data.subarray(f, f + cap), iface.link, Number.isFinite(ms) && Math.abs(ms) <= 8.64e15 ? ms : 0, orig, f);
        frames++;
      }
    } else if (btype === 3) {
      if (bodyEnd - body < 4) return fail("block-too-short", "A simple packet block is cut short.");
      const orig = view.getUint32(body, little);
      const cap = Math.min(orig, bodyEnd - body - 4, MAX_FRAME);
      const iface = ifaces[0];
      if (!iface) skipped++;
      else {
        if (frames >= maxFrames) return fail("too-many-packets", "The capture holds more packets than this tool will load.");
        sink(data.subarray(body + 4, body + 4 + cap), iface.link, 0, orig, body + 4);
        frames++;
      }
    }
    off += len;
  }
  return { frames, skipped, links: [...links] };
}
