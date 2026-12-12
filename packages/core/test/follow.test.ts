import { describe, expect, it } from "vitest";
import { TCP, followStream, frameBytes, hexDump, labCapture, readCapture, writeCapture, type Packet } from "../src";

const seg = (ts: number, from: "c" | "s", seq: number, data: string, flags = TCP.ACK | TCP.PSH): Packet => ({ ts, src: from === "c" ? "10.0.0.2" : "10.0.0.9", dst: from === "c" ? "10.0.0.9" : "10.0.0.2", sport: from === "c" ? 50000 : 80, dport: from === "c" ? 80 : 50000, proto: "tcp", len: 54 + data.length, flags, ttl: 64, payloadLen: data.length, seq, ack: 1, payload: new TextEncoder().encode(data) });

describe("follow stream", () => {
  it("puts out-of-order and repeated segments back in order, from the file's bytes", () => {
    const pk = [seg(1, "c", 100, "GET /a HTTP/1.1\r\n"), seg(3, "c", 117, "Host: x.example\r\n\r\n"), seg(2, "c", 117, "Host: x.example\r\n\r\n"), seg(4, "s", 500, "HTTP/1.1 200 OK\r\n\r\nhello")];
    const file = writeCapture(pk);
    const cap = readCapture(file);
    const f = followStream(file, cap.packets, 1)!;
    expect(f.chunks.map((c) => c.dir)).toEqual(["client", "server"]);
    expect(f.chunks[0].text).toBe("GET /a HTTP/1.1\r\nHost: x.example\r\n\r\n");
    expect(f.chunks[1].text).toContain("hello");
    expect(f.duplicates).toBe(1);
  });

  it("masks the login in the cleartext lab capture unless asked to reveal", () => {
    const file = writeCapture(labCapture("lateral").packets);
    const cap = readCapture(file);
    const p = cap.packets.find((x) => x.cred)!;
    const masked = followStream(file, cap.packets, p.no!)!;
    const all = masked.chunks.map((c) => c.text).join("");
    expect(all).not.toMatch(/Spring2026|Winter-2026|c3ZjLWJhY2t1cDpTcHJpbmcyMDI2LWxhYg/);
    const shown = followStream(file, cap.packets, p.no!, { reveal: true })!;
    expect(shown.chunks.map((c) => c.text).join("")).toMatch(/Basic|PASS/);
  });

  it("caps what it keeps for one conversation", () => {
    const big = "x".repeat(1400);
    const pk = Array.from({ length: 100 }, (_, i) => seg(i, "c", 1000 + i * 1400, big));
    const file = writeCapture(pk);
    const cap = readCapture(file);
    const f = followStream(file, cap.packets, 1, { maxBytes: 8192 })!;
    expect(f.truncated).toBe(true);
    expect(f.chunks.reduce((n, c) => n + c.bytes.length, 0)).toBeLessThanOrEqual(8192);
  });

  it("returns null for a frame that is not there, and dumps hex with an ASCII column", () => {
    const file = writeCapture([seg(1, "c", 1, "hi")]);
    const cap = readCapture(file);
    expect(followStream(file, cap.packets, 999)).toBeNull();
    const rows = hexDump(frameBytes(file, cap.packets[0]), false);
    expect(rows[0].hex.length).toBe(16);
    expect(rows.map((r) => r.ascii).join("")).toContain("hi");
  });
});
