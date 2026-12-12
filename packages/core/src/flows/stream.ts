/** One contiguous run of bytes in one direction of a conversation. */
export type StreamChunk = { dir: 0 | 1; data: Uint8Array; ts: number; at: number };

type Seg = { rel: number; data: Uint8Array; ts: number };

/** Signed distance from `base` to `seq` on the 32-bit sequence circle. */
const dist = (seq: number, base: number) => ((seq - base) | 0);

/**
 * Rebuilds the byte stream of a TCP conversation from segments that may arrive out of order, twice,
 * or overlapping. Direction 0 is the side that sent the first segment. Each direction keeps at most
 * `maxBytes`, so one huge download in a capture cannot exhaust memory.
 */
export class StreamReassembler {
  private base: [number | null, number | null] = [null, null];
  private segs: [Seg[], Seg[]] = [[], []];
  /** True for a direction once bytes past the limit were dropped. */
  truncated: [boolean, boolean] = [false, false];
  /** Segments seen again with the same sequence number: retransmissions, not new data. */
  duplicates = 0;

  constructor(private maxBytes = 65_536) {}

  add(dir: 0 | 1, seq: number, data: Uint8Array, ts: number, syn = false): void {
    if (syn) {
      // A SYN uses one sequence number but carries no data: the stream starts after it.
      this.base[dir] = (seq + 1) >>> 0;
      return;
    }
    if (!data.length) return;
    if (this.base[dir] === null) this.base[dir] = seq;
    else if (dist(seq, this.base[dir]!) < 0 && this.segs[dir].length === 0) this.base[dir] = seq;
    let rel = dist(seq, this.base[dir]!);
    if (rel < 0) {
      // Older than anything seen so far (the SYN was not captured): move the base back and shift what we have.
      const shift = -rel;
      for (const s of this.segs[dir]) s.rel += shift;
      this.base[dir] = seq;
      rel = 0;
    }
    if (rel >= this.maxBytes) {
      this.truncated[dir] = true;
      return;
    }
    if (rel + data.length > this.maxBytes) {
      this.truncated[dir] = true;
      data = data.subarray(0, this.maxBytes - rel);
    }
    if (this.segs[dir].some((s) => s.rel === rel && s.data.length >= data.length)) {
      this.duplicates++;
      return;
    }
    this.segs[dir].push({ rel, data, ts });
  }

  /** The bytes of one direction in sequence order. A hole in the capture is shown as a gap, not skipped silently. */
  stream(dir: 0 | 1): { data: Uint8Array; gaps: { at: number; missing: number }[] } {
    const sorted = [...this.segs[dir]].sort((a, b) => a.rel - b.rel || b.data.length - a.data.length);
    const parts: Uint8Array[] = [];
    const gaps: { at: number; missing: number }[] = [];
    let cursor = 0;
    for (const s of sorted) {
      if (s.rel > cursor) {
        gaps.push({ at: cursor, missing: s.rel - cursor });
        cursor = s.rel;
      }
      const skip = cursor - s.rel;
      if (skip >= s.data.length) continue;
      parts.push(skip ? s.data.subarray(skip) : s.data);
      cursor = s.rel + s.data.length;
    }
    const out = new Uint8Array(cursor && parts.length ? parts.reduce((n, p) => n + p.length, 0) : 0);
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return { data: out, gaps };
  }

  /** Both directions as one conversation: runs of bytes, in the order the first byte of each run was seen. */
  conversation(): StreamChunk[] {
    const out: StreamChunk[] = [];
    for (const dir of [0, 1] as const) {
      const sorted = [...this.segs[dir]].sort((a, b) => a.rel - b.rel || b.data.length - a.data.length);
      let cursor = -1;
      for (const s of sorted) {
        const end = s.rel + s.data.length;
        if (end <= cursor) continue;
        const skip = Math.max(0, cursor - s.rel);
        const data = skip ? s.data.subarray(skip) : s.data;
        const last = out[out.length - 1];
        if (last && last.dir === dir && cursor === s.rel + skip && cursor >= 0 && last.at + last.data.length === s.rel + skip) {
          const merged = new Uint8Array(last.data.length + data.length);
          merged.set(last.data);
          merged.set(data, last.data.length);
          last.data = merged;
        } else out.push({ dir, data, ts: s.ts, at: s.rel + skip });
        cursor = end;
      }
    }
    return out.sort((a, b) => a.ts - b.ts || a.dir - b.dir);
  }
}
