import { describe, expect, it } from "vitest";
import { buildClientHello, CLIENT_PROFILES, ja4, parseClientHello, readCapture, writeCapture, LINK, type Packet } from "../src";
import { TCP } from "../src/types";

const pk = (o: Partial<Packet> = {}): Packet => ({ ts: 1_700_000_000_250.5, src: "10.0.0.5", dst: "93.184.216.34", sport: 51515, dport: 443, proto: "tcp", len: 74, flags: TCP.SYN, ttl: 64, payloadLen: 0, ...o });
const sample = [pk(), pk({ ts: 1_700_000_001_000, proto: "udp", sport: 5353, dport: 53, flags: 0, dnsQuery: "api.github.com", payloadLen: 32 }), pk({ ts: 1_700_000_002_000, proto: "icmp", sport: 0, dport: 0, flags: 0, payloadLen: 56 })];

describe("link layers, byte orders and formats", () => {
  const links = [LINK.ETHERNET, LINK.SLL, LINK.SLL2, LINK.RAW, LINK.NULL];
  for (const format of ["pcap", "pcapng"] as const)
    for (const little of [true, false])
      for (const link of links) {
        it(`${format} ${little ? "little" : "big"}-endian, link type ${link}`, () => {
          const cap = readCapture(writeCapture(sample, { format, link, little }));
          expect(cap.error).toBeUndefined();
          expect(cap.format).toBe(format);
          expect(cap.packets).toHaveLength(3);
          expect(cap.packets[0]).toMatchObject({ src: "10.0.0.5", dst: "93.184.216.34", sport: 51515, dport: 443, proto: "tcp", no: 1 });
          expect(cap.packets[1].dnsQuery).toBe("api.github.com");
          expect(cap.packets[2].proto).toBe("icmp");
          expect(cap.packets[2].no).toBe(3);
          expect(cap.packets[1].ts).toBeCloseTo(sample[1].ts, 0);
        });
      }

  it("reads nanosecond pcap timestamps", () => {
    const cap = readCapture(writeCapture(sample, { nano: true }));
    expect(cap.packets[0].ts).toBeCloseTo(sample[0].ts, 2);
  });

  it("counts frames it does not read instead of failing", () => {
    const cap = readCapture(writeCapture(sample, { link: LINK.ETHERNET }));
    expect(cap.skipped).toBe(0);
  });
});

describe("hostile captures", () => {
  const head = (blocks: number[][]) => {
    const good = writeCapture(sample, { format: "pcapng" });
    const shb = good.slice(0, 28);
    const idb = good.slice(28, 48);
    const extra = blocks.flat();
    const out = new Uint8Array(shb.length + idb.length + extra.length);
    out.set(shb);
    out.set(idb, shb.length);
    out.set(extra, shb.length + idb.length);
    return out;
  };
  const u32 = (n: number) => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255];
  const timed = (data: Uint8Array) => {
    let best = Infinity;
    let cap = readCapture(data);
    for (let i = 0; i < 7; i++) {
      const t0 = performance.now();
      cap = readCapture(data);
      best = Math.min(best, performance.now() - t0);
    }
    return { cap, ms: best };
  };

  it("a block length of zero stops cleanly and quickly", () => {
    const { cap, ms } = timed(head([[...u32(6), ...u32(0), ...u32(0)]]));
    expect(cap.error?.code).toBe("block-too-short");
    expect(ms).toBeLessThan(5);
  });
  it("a block shorter than 12 bytes stops cleanly", () => {
    const { cap, ms } = timed(head([[...u32(6), ...u32(8), ...u32(8)]]));
    expect(cap.error?.code).toBe("block-too-short");
    expect(ms).toBeLessThan(5);
  });
  it("a block that claims 4 GB stops without allocating it", () => {
    const { cap, ms } = timed(head([[...u32(6), ...u32(0xffffffff), ...u32(0xffffffff)]]));
    expect(cap.error?.code).toBe("block-too-long");
    expect(ms).toBeLessThan(5);
  });
  it("a block length that is not a multiple of 4 stops cleanly", () => {
    const { cap } = timed(head([[...u32(6), ...u32(13), ...u32(13)]]));
    expect(cap.error?.code).toBe("block-unaligned");
  });
  it("keeps the frames before a truncated last frame and says where it stopped", () => {
    const whole = writeCapture(sample, { format: "pcapng" });
    const cut = whole.slice(0, whole.length - 10);
    const { cap, ms } = timed(cut);
    expect(cap.packets).toHaveLength(2);
    expect(cap.error?.code).toBe("block-truncated");
    expect(cap.error?.offset).toBeGreaterThan(0);
    expect(ms).toBeLessThan(5);
  });
  it("a classic pcap record with an impossible size stops cleanly", () => {
    const good = writeCapture(sample);
    const bad = good.slice();
    new DataView(bad.buffer).setUint32(24 + 8, 0x7fffffff, true);
    const { cap, ms } = timed(bad);
    expect(cap.error?.code).toBe("bad-record");
    expect(ms).toBeLessThan(5);
  });
  it("refuses a capture with more packets than the cap, before decoding them all", () => {
    const many = writeCapture(Array.from({ length: 50 }, (_, i) => pk({ ts: 1_700_000_000_000 + i })), { format: "pcapng" });
    const cap = readCapture(many, { maxPackets: 10 });
    expect(cap.error?.code).toBe("too-many-packets");
    expect(cap.packets.length).toBeLessThanOrEqual(10);
  });
  it("says plainly when a file is not a capture at all", () => {
    expect(readCapture(new TextEncoder().encode("hello world, this is not a capture file at all")).error?.code).toBe("not-a-capture");
    expect(readCapture(new Uint8Array(0)).error?.code).toBe("not-a-capture");
  });
  it("never throws on random bytes", () => {
    let s = 12345;
    for (let n = 0; n < 200; n++) {
      const b = new Uint8Array(200 + (n % 50));
      for (let i = 0; i < b.length; i++) b[i] = (s = (Math.imul(s, 1103515245) + 12345) >>> 0) >>> 24;
      if (n % 3 === 0) b.set([0x0a, 0x0d, 0x0d, 0x0a]);
      expect(() => readCapture(b)).not.toThrow();
    }
  });
});

describe("JA4 does not depend on extension order", () => {
  it("gives one fingerprint for any shuffle of the same extensions", () => {
    const base = CLIENT_PROFILES.find((p) => p.id === "chromium")!;
    const fp = (exts: number[]) => {
      const bytes = buildClientHello({ ...base, extensions: exts }, "example.com", 7);
      return ja4(parseClientHello(bytes, 0, bytes.length));
    };
    const ref = fp(base.extensions);
    let s = 99;
    for (let n = 0; n < 12; n++) {
      const shuffled = [...base.extensions];
      for (let i = shuffled.length - 1; i > 0; i--) {
        s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
        const j = s % (i + 1);
        [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
      }
      expect(fp(shuffled)).toBe(ref);
    }
  });
});
