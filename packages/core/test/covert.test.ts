import { describe, expect, it } from "vitest";
import { Rng, Sensor, TCP, byteEntropy, dgaScore, parseDns, standardPingPayload, type Alert, type Packet } from "../src";
import { dnsBytes } from "../src/lab/generator";

const run = (packets: Packet[]) => {
  const out: Alert[] = [];
  const s = new Sensor({ onAlert: (a, n) => n && out.push(a) });
  for (const p of packets) s.ingest(p);
  s.flows.flush();
  return out;
};
const base = (o: Partial<Packet>): Packet => ({ ts: 1_700_000_000_000, src: "192.168.1.50", dst: "192.168.1.1", sport: 40000, dport: 53, proto: "udp", len: 90, flags: 0, ttl: 64, payloadLen: 40, ...o });

describe("DGA names", () => {
  const r = new Rng(5);
  const letters = "abcdefghijklmnopqrstuvwxyz0123456789";
  const generated = Array.from({ length: 200 }, () => Array.from({ length: r.int(10, 18) }, () => letters[r.int(0, 35)]).join(""));
  const benign = ["google", "facebook", "wikipedia", "microsoft", "amazon", "netflix", "github", "stackoverflow", "cloudflare", "linkedin", "instagram", "twitter", "youtube", "spotify", "dropbox", "salesforce", "mozilla", "windowsupdate", "ubuntu", "debian", "openstreetmap", "reddit", "bbc", "nytimes", "apple", "icloud", "outlook", "office365", "slack", "zoom", "atlassian", "paypal", "stripe", "shopify", "wordpress", "medium", "quora", "pinterest", "tumblr", "twitch"];

  it("scores generated names high and real names low", () => {
    const hit = generated.filter((n) => dgaScore(n) >= 0.5).length;
    const fa = benign.filter((n) => dgaScore(n) >= 0.5).length;
    expect(hit / generated.length).toBeGreaterThan(0.85);
    expect(fa / benign.length).toBeLessThan(0.05);
  });

  it("raises an alert for a burst of refused, machine-made names", () => {
    const pk: Packet[] = [];
    generated.slice(0, 30).forEach((n, i) => {
      const name = `${n}.com`;
      pk.push(base({ ts: 1_700_000_000_000 + i * 800, src: "192.168.1.1", dst: "192.168.1.50", sport: 53, dport: 40000 + i, payload: dnsBytes(i, name, { response: true, rcode: 3 }), dns: { response: true, rcode: 3, answers: [], service: "dns" }, dnsQuery: name }));
    });
    expect(run(pk).some((a) => a.type === "dga")).toBe(true);
  });

  it("does not for a few refused real names", () => {
    const pk: Packet[] = benign.slice(0, 12).map((n, i) => base({ ts: 1_700_000_000_000 + i * 800, src: "192.168.1.1", dst: "192.168.1.50", sport: 53, dport: 40000 + i, dns: { response: true, rcode: 3, answers: [], service: "dns" }, dnsQuery: `${n}.com` }));
    expect(run(pk).some((a) => a.type === "dga")).toBe(false);
  });
});

describe("fast flux", () => {
  const answer = (i: number, name: string, ttl: number): Packet => base({ ts: 1_700_000_000_000 + i * 5000, src: "192.168.1.1", dst: "192.168.1.50", sport: 53, dport: 41000, dnsQuery: name, dns: { response: true, rcode: 0, answers: [{ type: 1, ttl, data: `${20 + i * 9}.${10 + i * 7}.${i}.9` }], service: "dns" } });
  it("flags one name that keeps moving between networks with a tiny lifetime", () => {
    const out = run(Array.from({ length: 14 }, (_, i) => answer(i, "bank-update.example.biz", 10)));
    expect(out.some((a) => a.type === "fast_flux")).toBe(true);
  });
  it("leaves a CDN alone, and a name whose lifetime is long", () => {
    expect(run(Array.from({ length: 14 }, (_, i) => answer(i, "e1234.a.akamaiedge.net", 10))).some((a) => a.type === "fast_flux")).toBe(false);
    expect(run(Array.from({ length: 14 }, (_, i) => answer(i, "shop.example.com", 300))).some((a) => a.type === "fast_flux")).toBe(false);
  });
});

describe("ICMP and HTTP covert channels", () => {
  const ping = (i: number, payload: Uint8Array, std: boolean): Packet => base({ ts: 1_700_000_000_000 + i * 1000, dst: "203.0.113.5", proto: "icmp", sport: 0, dport: 0, payloadLen: payload.length, payload, icmp: { type: 8, code: 0, entropy: byteEntropy(payload, 0, payload.length), standard: std } });
  it("flags pings that carry random bytes", () => {
    const r = new Rng(3);
    const out = run(Array.from({ length: 12 }, (_, i) => ping(i, Uint8Array.from({ length: 120 }, () => r.int(0, 255)), false)));
    expect(out.some((a) => a.type === "icmp_tunnel")).toBe(true);
  });
  it("recognises the padding real ping tools use", () => {
    const linux = new Uint8Array(56);
    for (let k = 8; k < 56; k++) linux[k] = 0x10 + (k - 8);
    const windows = Uint8Array.from({ length: 32 }, (_, k) => 0x61 + (k % 23));
    expect(standardPingPayload(linux, 0, 56)).toBe(true);
    expect(standardPingPayload(windows, 0, 32)).toBe(true);
    expect(standardPingPayload(Uint8Array.from({ length: 56 }, (_, k) => (k * 37 + 11) & 255), 0, 56)).toBe(false);
    expect(run(Array.from({ length: 12 }, (_, i) => ping(i, linux, true))).some((a) => a.type === "icmp_tunnel")).toBe(false);
  });
  it("flags cookies that change every request and look random, not a steady session cookie", () => {
    const r = new Rng(9);
    const req = (i: number, cookie: string): Packet => base({ ts: 1_700_000_000_000 + i * 2000, dst: "203.0.113.7", sport: 41000 + i, dport: 80, proto: "tcp", flags: TCP.ACK | TCP.PSH, http: { method: "GET", host: "cdn.example.net", cookieLen: cookie.length, cookie } });
    const rand = () => "d=" + Array.from({ length: 60 }, () => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[r.int(0, 61)]).join("");
    expect(run(Array.from({ length: 10 }, (_, i) => req(i, rand()))).some((a) => a.type === "http_covert")).toBe(true);
    const steady = "session=" + "a1b2c3d4e5f6a7b8c9d0".repeat(3);
    expect(run(Array.from({ length: 10 }, (_, i) => req(i, steady))).some((a) => a.type === "http_covert")).toBe(false);
  });
});

describe("DNS parsing", () => {
  it("reads names, answers and refusals, and survives hostile input", () => {
    const m = parseDns(dnsBytes(7, "mail.example.org", { response: true, answers: [{ ip: "198.51.100.77", ttl: 42 }] }), 0, 200)!;
    expect(m.qname).toBe("mail.example.org");
    expect(m.answers[0]).toMatchObject({ type: 1, ttl: 42, data: "198.51.100.77" });
    expect(parseDns(dnsBytes(7, "x.example", { response: true, rcode: 3 }), 0, 200)!.rcode).toBe(3);
    // A name pointer that points at itself must not loop.
    const loop = Uint8Array.from([0, 1, 0x81, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1]);
    expect(() => parseDns(loop, 0, loop.length)).not.toThrow();
    let s = 1;
    for (let n = 0; n < 300; n++) {
      const b = Uint8Array.from({ length: 12 + (n % 80) }, () => (s = (Math.imul(s, 1103515245) + 12345) >>> 0) >>> 24);
      expect(() => parseDns(b, 0, b.length)).not.toThrow();
    }
  });
});

describe("review fixes", () => {
  it("scales in a straight line on a flood of pings, not as the square", () => {
    const flood = (n: number) => {
      const r = new Rng(4);
      const pk = Array.from({ length: n }, (_, i) => base({ ts: 1_700_000_000_000, dst: "203.0.113.5", proto: "icmp", sport: 0, dport: 0, payloadLen: 64, payload: Uint8Array.from({ length: 64 }, () => r.int(0, 255)), icmp: { type: 8, code: 0, entropy: 8, standard: false }, no: i + 1 }));
      const t = performance.now();
      run(pk);
      return performance.now() - t;
    };
    flood(2000); // warm up
    const small = flood(8000);
    const big = flood(32000);
    // Four times the packets should take about four times as long. Squared growth would be sixteen.
    expect(big / small).toBeLessThan(8);
  });

  it("groups IPv6 answers by network, so a few short-lived v6 addresses are not fast flux", () => {
    const answer = (i: number): Packet => base({ ts: 1_700_000_000_000 + i * 5000, src: "192.168.1.1", dst: "192.168.1.50", sport: 53, dport: 41000, dnsQuery: "v6.example.com", dns: { response: true, rcode: 0, answers: [{ type: 28, ttl: 10, data: `2001:db8::${i + 1}` }], service: "dns" } });
    expect(run(Array.from({ length: 14 }, (_, i) => answer(i))).some((a) => a.type === "fast_flux")).toBe(false);
  });
});
