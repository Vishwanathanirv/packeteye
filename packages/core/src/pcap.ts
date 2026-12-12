import { buildClientHello, profileById } from "./tls";
import { TCP, type Packet } from "./types";

/**
 * Dependency-free libpcap reader and writer. Supports microsecond and nanosecond pcap,
 * both byte orders, and Ethernet (with 802.1Q VLAN tags), raw IPv4 and Linux "cooked" capture.
 * The streaming reader accepts arbitrary chunks, so it can parse `tcpdump -w -` output live.
 */

const LINK_ETHERNET = 1;

import { decodeFrame } from "./dissector/l2-l4";
import { parseDns } from "./dissector/l7";
export { decodeFrame };

/** Reads the first query name from a DNS message. */
export function parseDnsQuery(b: Uint8Array, off: number, end: number): string | undefined {
  return parseDns(b, off, end)?.qname;
}

type Header = { little: boolean; nano: boolean; linkType: number };

export class PcapStreamReader {
  private buf = new Uint8Array(0);
  private header: Header | null = null;
  packets = 0;
  skipped = 0;
  private frames = 0;

  constructor(private onPacket: (p: Packet) => void) {}

  push(chunk: Uint8Array): void {
    const merged = new Uint8Array(this.buf.length + chunk.length);
    merged.set(this.buf);
    merged.set(chunk, this.buf.length);
    this.buf = merged;
    let off = 0;
    const view = new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.byteLength);
    if (!this.header) {
      if (this.buf.length < 24) return;
      const magic = view.getUint32(0, false);
      const table: Record<number, Omit<Header, "linkType">> = {
        0xa1b2c3d4: { little: false, nano: false },
        0xd4c3b2a1: { little: true, nano: false },
        0xa1b23c4d: { little: false, nano: true },
        0x4d3cb2a1: { little: true, nano: true },
      };
      const h = table[magic];
      if (!h) throw new Error("Not a pcap file (use readCapture for pcapng).");
      this.header = { ...h, linkType: view.getUint32(20, h.little) };
      off = 24;
    }
    const { little, nano, linkType } = this.header;
    while (this.buf.length - off >= 16) {
      const sec = view.getUint32(off, little);
      const frac = view.getUint32(off + 4, little);
      const incl = view.getUint32(off + 8, little);
      const orig = view.getUint32(off + 12, little);
      if (incl > 262_144) throw new Error("Corrupt pcap record");
      if (this.buf.length - off - 16 < incl) break;
      const ts = sec * 1000 + (nano ? frac / 1e6 : frac / 1e3);
      const p = decodeFrame(this.buf.subarray(off + 16, off + 16 + incl), linkType, ts, orig, { no: ++this.frames });
      if (p) {
        this.packets++;
        this.onPacket(p);
      } else this.skipped++;
      off += 16 + incl;
    }
    this.buf = this.buf.slice(off);
  }
}

export function readPcap(data: Uint8Array): { packets: Packet[]; skipped: number } {
  const packets: Packet[] = [];
  const r = new PcapStreamReader((p) => packets.push(p));
  r.push(data);
  return { packets, skipped: r.skipped };
}

// ---------- writer (used by the simulator to export realistic captures) ----------

const ipBytes = (ip: string) => ip.split(".").map(Number);

function encodeDns(name: string): number[] {
  const out = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
  for (const label of name.split(".")) {
    out.push(label.length, ...[...label].map((c) => c.charCodeAt(0)));
  }
  out.push(0, 0, 1, 0, 1);
  return out;
}

const macBytes = (m: string) => m.split(":").map((h) => parseInt(h, 16));

/** An Ethernet frame carrying an ARP request or reply. */
function encodeArp(p: Packet): Uint8Array {
  const a = p.arp!;
  const f = new Uint8Array(42);
  f.set(a.op === 1 || a.spa === a.tpa ? [255, 255, 255, 255, 255, 255] : macBytes(a.tha), 0);
  f.set(macBytes(a.sha), 6);
  f.set([0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, a.op], 12);
  f.set(macBytes(a.sha), 22);
  f.set(ipBytes(a.spa), 28);
  f.set(macBytes(a.tha), 32);
  f.set(ipBytes(a.tpa), 38);
  return f;
}

/** Rebuilds the ClientHello bytes for a simulated TLS packet. */
function helloBytes(p: Packet): Uint8Array | null {
  const profile = p.tls?.client ? profileById(p.tls.client) : undefined;
  return profile ? buildClientHello(profile, p.tls!.sni, p.sport) : null;
}

/** Builds an Ethernet/IPv4 frame for a packet. Payload bytes are zero except DNS questions and TLS ClientHellos. */
export function encodeFrame(p: Packet): Uint8Array {
  if (p.proto === "arp" && p.arp) return encodeArp(p);
  const raw = p.payload;
  const dns = !raw && p.proto === "udp" && p.dnsQuery && !p.dns ? encodeDns(p.dnsQuery) : null;
  const hello = !raw && p.proto === "tcp" ? helloBytes(p) : null;
  const l4Len = p.proto === "tcp" ? 20 : 8;
  const payload = raw ? raw.length : dns ? dns.length : hello ? hello.length : Math.min(p.payloadLen, 1400);
  const ipLen = 20 + l4Len + payload;
  const f = new Uint8Array(14 + ipLen);
  f.set([0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00]);
  const o = 14;
  f[o] = 0x45;
  f[o + 2] = ipLen >> 8;
  f[o + 3] = ipLen & 0xff;
  f[o + 8] = p.ttl;
  f[o + 9] = p.proto === "tcp" ? 6 : p.proto === "udp" ? 17 : 1;
  f.set(ipBytes(p.src), o + 12);
  f.set(ipBytes(p.dst), o + 16);
  const l4 = o + 20;
  if (p.proto !== "icmp") {
    f[l4] = p.sport >> 8;
    f[l4 + 1] = p.sport & 0xff;
    f[l4 + 2] = p.dport >> 8;
    f[l4 + 3] = p.dport & 0xff;
  }
  if (p.proto === "tcp") {
    f[l4 + 12] = 5 << 4;
    f[l4 + 13] = p.flags;
    if (p.seq !== undefined) f.set([p.seq >>> 24, (p.seq >>> 16) & 255, (p.seq >>> 8) & 255, p.seq & 255], l4 + 4);
    if (p.ack !== undefined) f.set([p.ack >>> 24, (p.ack >>> 16) & 255, (p.ack >>> 8) & 255, p.ack & 255], l4 + 8);
    if (hello) f.set(hello, l4 + 20);
    else if (raw) f.set(raw, l4 + 20);
  } else if (p.proto === "udp") {
    const ulen = 8 + payload;
    f[l4 + 4] = ulen >> 8;
    f[l4 + 5] = ulen & 0xff;
    if (dns) f.set(dns, l4 + 8);
    else if (raw) f.set(raw, l4 + 8);
  } else {
    f[l4] = p.icmp?.type ?? 8; // echo request unless told otherwise
    if (p.icmp) f[l4 + 1] = p.icmp.code;
    if (raw) f.set(raw, l4 + 8);
  }
  return f;
}

/**
 * Writes a pcap. `snaplen` truncates stored bytes like `tcpdump -s` (headers are all most detectors
 * need), except that DNS questions and TLS ClientHellos are always kept whole so the file can still
 * be fingerprinted.
 */
export function writePcap(packets: Packet[], snaplen = 65535): Uint8Array {
  let longest = snaplen;
  const full: number[] = [];
  const frames = packets.map((p) => {
    const f = encodeFrame(p);
    full.push(f.length);
    if (p.tls || p.dnsQuery || p.payload) {
      longest = Math.max(longest, f.length);
      return f;
    }
    return f.length > snaplen ? f.subarray(0, snaplen) : f;
  });
  const size = 24 + frames.reduce((a, f) => a + 16 + f.length, 0);
  const out = new Uint8Array(size);
  const v = new DataView(out.buffer);
  v.setUint32(0, 0xa1b2c3d4, true);
  v.setUint16(4, 2, true);
  v.setUint16(6, 4, true);
  v.setUint32(16, longest, true);
  v.setUint32(20, LINK_ETHERNET, true);
  let off = 24;
  packets.forEach((p, i) => {
    const f = frames[i];
    const sec = Math.floor(p.ts / 1000);
    v.setUint32(off, sec, true);
    v.setUint32(off + 4, Math.round((p.ts - sec * 1000) * 1000), true);
    v.setUint32(off + 8, f.length, true);
    v.setUint32(off + 12, Math.max(full[i], p.len), true);
    out.set(f, off + 16);
    off += 16 + f.length;
  });
  return out;
}

export const isSynOnly = (p: Packet) => p.proto === "tcp" && (p.flags & TCP.SYN) !== 0 && (p.flags & TCP.ACK) === 0;
