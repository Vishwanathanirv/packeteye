import { describe, expect, it } from "vitest";
import { analyzeBeacon, StreamReassembler } from "../src";

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

describe("TCP stream reassembly", () => {
  const req = "GET /login HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n";
  const parts = [req.slice(0, 20), req.slice(20, 45), req.slice(45, 70), req.slice(70)];
  const seqs = [1000, 1020, 1045, 1070];

  it("puts shuffled segments back in sequence order", () => {
    const r = new StreamReassembler();
    for (const i of [2, 0, 3, 1]) r.add(0, seqs[i], enc(parts[i]), i);
    expect(dec(r.stream(0).data)).toBe(req);
    expect(r.stream(0).gaps).toEqual([]);
  });

  it("ignores retransmitted segments", () => {
    const r = new StreamReassembler();
    for (const i of [0, 1, 1, 2, 0, 3, 3]) r.add(0, seqs[i], enc(parts[i]), i);
    expect(dec(r.stream(0).data)).toBe(req);
    expect(r.duplicates).toBeGreaterThan(0);
  });

  it("trims overlapping segments instead of repeating bytes", () => {
    const r = new StreamReassembler();
    r.add(0, 1000, enc(req.slice(0, 30)), 1);
    r.add(0, 1020, enc(req.slice(20, 60)), 2); // overlaps the first by 10 bytes
    r.add(0, 1060, enc(req.slice(60)), 3);
    expect(dec(r.stream(0).data)).toBe(req);
  });

  it("starts after the SYN, and survives sequence numbers that wrap around", () => {
    const r = new StreamReassembler();
    const isn = 0xfffffff0;
    r.add(0, isn, new Uint8Array(0), 0, true);
    r.add(0, (isn + 1 + 11) >>> 0, enc("WORLD"), 2); // crosses 2^32
    r.add(0, (isn + 1) >>> 0, enc("HELLO,HELLO"), 1);
    expect(dec(r.stream(0).data)).toBe("HELLO,HELLOWORLD");
  });

  it("shows a hole where a segment was never captured", () => {
    const r = new StreamReassembler();
    r.add(0, 1000, enc("aaaa"), 1);
    r.add(0, 1010, enc("bbbb"), 2);
    const s = r.stream(0);
    expect(s.gaps).toEqual([{ at: 4, missing: 6 }]);
  });

  it("keeps the two directions apart and in time order", () => {
    const r = new StreamReassembler();
    r.add(1, 5000, enc("HTTP/1.1 200 OK\r\n\r\n"), 20);
    r.add(0, 1000, enc("GET / HTTP/1.1\r\n\r\n"), 10);
    const c = r.conversation();
    expect(c.map((x) => x.dir)).toEqual([0, 1]);
    expect(dec(c[0].data)).toContain("GET /");
  });

  it("stops storing at the per-direction cap", () => {
    const r = new StreamReassembler(1000);
    for (let i = 0; i < 100; i++) r.add(0, 1000 + i * 100, new Uint8Array(100), i);
    expect(r.stream(0).data.length).toBeLessThanOrEqual(1000);
    expect(r.truncated[0]).toBe(true);
  });
});

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Callback times: `periodS` apart, each gap off by up to `jitter`, each callback lost with chance `loss`. */
function callbacks(seed: number, n: number, periodS: number, jitter: number, loss: number): number[] {
  const r = rng(seed);
  const out: number[] = [];
  let t = 0;
  for (let i = 0; i < n; i++) {
    t += periodS * 1000 * (1 + (r() * 2 - 1) * jitter);
    if (r() >= loss) out.push(t);
  }
  return out;
}

describe("beacon detection", () => {
  it("finds a 60 second callback with 20% jitter and 10% lost callbacks, every time", () => {
    for (let seed = 1; seed <= 40; seed++) {
      const r = analyzeBeacon(callbacks(seed, 40, 60, 0.2, 0.1));
      expect(r.periodic, `seed ${seed}: ${r.reason}`).toBe(true);
      expect(r.periodMs).toBeGreaterThan(54_000);
      expect(r.periodMs).toBeLessThan(66_000);
    }
  });

  it("still finds it at 30% jitter with 10% loss in most runs", () => {
    let hit = 0;
    for (let seed = 1; seed <= 40; seed++) if (analyzeBeacon(callbacks(seed, 40, 60, 0.3, 0.1)).periodic) hit++;
    expect(hit / 40).toBeGreaterThan(0.8);
  });

  it("does not call a person browsing a beacon", () => {
    for (let seed = 1; seed <= 40; seed++) {
      const r = rng(seed);
      let t = 0;
      const ts = Array.from({ length: 40 }, () => (t += -Math.log(1 - r()) * 20_000));
      expect(analyzeBeacon(ts).periodic, `seed ${seed}`).toBe(false);
    }
  });

  it("rarely calls random timing a beacon, even over many trials", () => {
    let hit = 0;
    for (let seed = 1; seed <= 400; seed++) {
      const r = rng(seed * 7919);
      let t = 0;
      const mean = [5_000, 20_000, 55_000][seed % 3];
      const ts = Array.from({ length: 8 + (seed % 20) }, () => (t += -Math.log(1 - r()) * mean));
      if (analyzeBeacon(ts).periodic) hit++;
    }
    expect(hit / 400).toBeLessThan(0.02);
  });

  it("does not call a video stream or a download a beacon", () => {
    // Segments every 4 seconds, 1.5 MB each: perfectly regular, but bulk.
    const seg = Array.from({ length: 60 }, (_, i) => i * 4000 + (i % 3) * 20);
    expect(analyzeBeacon(seg, seg.map(() => 1_500_000)).periodic).toBe(false);
    // A download's packets arrive every few milliseconds.
    const packets = Array.from({ length: 5000 }, (_, i) => i * 8);
    expect(analyzeBeacon(packets).periodic).toBe(false);
  });

  it("needs enough events to say anything", () => {
    expect(analyzeBeacon([0, 60_000, 120_000]).periodic).toBe(false);
  });

  it("returns an interval profile with its tallest bar at the real period", () => {
    const r = analyzeBeacon(callbacks(5, 60, 60, 0.1, 0));
    const peak = r.profile.reduce((a, b) => (b.count > a.count ? b : a));
    expect(peak.fromMs).toBeLessThanOrEqual(66_000);
    expect(peak.toMs).toBeGreaterThanOrEqual(54_000);
  });
});

describe("conversation order", () => {
  it("keeps replies between the requests they answer", () => {
    const r = new StreamReassembler();
    const e = (s: string) => new TextEncoder().encode(s);
    r.add(0, 100, e("USER a\r\n"), 1);
    r.add(1, 500, e("331 pw\r\n"), 2);
    r.add(0, 108, e("PASS x\r\n"), 3);
    r.add(1, 508, e("230 ok\r\n"), 4);
    const c = r.conversation().map((x) => [x.dir, new TextDecoder().decode(x.data)]);
    expect(c).toEqual([[0, "USER a\r\n"], [1, "331 pw\r\n"], [0, "PASS x\r\n"], [1, "230 ok\r\n"]]);
  });
});
