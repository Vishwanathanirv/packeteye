import { looksLikeClientHello, parseClientHello, ja4 } from "../tls";
import type { Packet, Proto } from "../types";
import { byteEntropy, findCleartextCred, parseDns, parseHttpRequest, standardPingPayload } from "./l7";

/** Link-layer types this dissector reads. Anything else is counted as skipped, never guessed at. */
export const LINK = { NULL: 0, ETHERNET: 1, RAW: 101, RAW_ALT: 228, SLL: 113, SLL2: 276 } as const;
export const SUPPORTED_LINKS: number[] = [LINK.NULL, LINK.ETHERNET, LINK.RAW, LINK.RAW_ALT, LINK.SLL, LINK.SLL2];

export type FrameMeta = { no?: number; off?: number; caplen?: number };

const ip4 = (b: Uint8Array, o: number) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
const mac = (b: Uint8Array, o: number) => Array.from(b.subarray(o, o + 6), (x) => x.toString(16).padStart(2, "0")).join(":");

/** IPv6 text form with the longest run of zero groups collapsed. */
function ip6(b: Uint8Array, o: number): string {
  const g = Array.from({ length: 8 }, (_, i) => (b[o + 2 * i] << 8) | b[o + 2 * i + 1]);
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i > 1) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const h = g.map((x) => x.toString(16));
  return best < 0 ? h.join(":") : `${h.slice(0, best).join(":")}::${h.slice(best + bestLen).join(":")}`;
}

type L3 = { v: 4 | 6; start: number };

/** Finds the IP header inside a frame, or the ARP payload. Returns null for anything else. */
function link(frame: Uint8Array, linkType: number): { l3?: L3; arp?: number; smac?: number } | null {
  if (linkType === LINK.ETHERNET) {
    if (frame.length < 14) return null;
    let type = (frame[12] << 8) | frame[13];
    let o = 14;
    while ((type === 0x8100 || type === 0x88a8) && frame.length >= o + 4) {
      type = (frame[o + 2] << 8) | frame[o + 3];
      o += 4;
    }
    if (type === 0x0800) return { l3: { v: 4, start: o } };
    if (type === 0x86dd) return { l3: { v: 6, start: o } };
    if (type === 0x0806) return { arp: o, smac: 6 };
    return null;
  }
  if (linkType === LINK.SLL) {
    if (frame.length < 16) return null;
    const type = (frame[14] << 8) | frame[15];
    return type === 0x0800 ? { l3: { v: 4, start: 16 } } : type === 0x86dd ? { l3: { v: 6, start: 16 } } : type === 0x0806 ? { arp: 16 } : null;
  }
  if (linkType === LINK.SLL2) {
    if (frame.length < 20) return null;
    const type = (frame[0] << 8) | frame[1];
    return type === 0x0800 ? { l3: { v: 4, start: 20 } } : type === 0x86dd ? { l3: { v: 6, start: 20 } } : type === 0x0806 ? { arp: 20 } : null;
  }
  if (linkType === LINK.NULL) {
    // Four bytes of address family in the capturing machine's byte order: 2 is IPv4, 24/28/30 are IPv6.
    if (frame.length < 5) return null;
    const le = frame[0] | (frame[1] << 8) | (frame[2] << 16) | (frame[3] << 24);
    const be = (frame[0] << 24) | (frame[1] << 16) | (frame[2] << 8) | frame[3];
    const fam = le > 0 && le < 64 ? le : be;
    if (fam === 2) return { l3: { v: 4, start: 4 } };
    if (fam === 24 || fam === 28 || fam === 30) return { l3: { v: 6, start: 4 } };
    return null;
  }
  if (linkType === LINK.RAW || linkType === LINK.RAW_ALT) {
    if (frame.length < 1) return null;
    const v = frame[0] >> 4;
    return v === 4 ? { l3: { v: 4, start: 0 } } : v === 6 ? { l3: { v: 6, start: 0 } } : null;
  }
  return null;
}

/** Decodes one frame into a Packet, or null for traffic this sensor does not read. Never throws. */
export function decodeFrame(frame: Uint8Array, linkType: number, ts: number, wireLen: number, meta: FrameMeta = {}): Packet | null {
  const where = link(frame, linkType);
  if (!where) return null;
  const tag = { ...(meta.no !== undefined ? { no: meta.no } : {}), ...(meta.off !== undefined ? { off: meta.off } : {}), ...(meta.caplen !== undefined ? { caplen: meta.caplen } : {}), link: linkType };

  if (where.arp !== undefined) {
    const a = where.arp;
    if (frame.length < a + 28 || ((frame[a] << 8) | frame[a + 1]) !== 1 || frame[a + 4] !== 6 || frame[a + 5] !== 4) return null;
    const op = (frame[a + 6] << 8) | frame[a + 7];
    const arp = { op, sha: mac(frame, a + 8), spa: ip4(frame, a + 14), tha: mac(frame, a + 18), tpa: ip4(frame, a + 24) };
    return { ts, src: arp.spa, dst: arp.tpa, sport: 0, dport: 0, proto: "arp", len: wireLen, flags: 0, ttl: 0, payloadLen: 0, arp, ...tag };
  }

  const l3 = where.l3!;
  const o = l3.start;
  let proto: Proto;
  let protoNum: number;
  let src: string;
  let dst: string;
  let ttl: number;
  let l4: number;
  let ipEnd: number;
  let totalPayload: number;
  let frag = false;
  let later = false;

  if (l3.v === 4) {
    if (frame.length < o + 20 || frame[o] >> 4 !== 4) return null;
    const ihl = (frame[o] & 0x0f) * 4;
    if (ihl < 20) return null;
    // A total length of 0 is what Linux records for TCP segmentation offload; use the captured bytes.
    const hdrLen = (frame[o + 2] << 8) | frame[o + 3];
    const totalLen = hdrLen === 0 ? frame.length - o : hdrLen;
    if (totalLen < ihl) return null;
    const fragField = ((frame[o + 6] & 0x3f) << 8) | frame[o + 7];
    const fragOff = fragField & 0x1fff;
    frag = fragOff !== 0 || (frame[o + 6] & 0x20) !== 0;
    later = fragOff !== 0;
    protoNum = frame[o + 9];
    ttl = frame[o + 8];
    src = ip4(frame, o + 12);
    dst = ip4(frame, o + 16);
    l4 = o + ihl;
    ipEnd = Math.min(frame.length, o + totalLen);
    totalPayload = totalLen - ihl;
  } else {
    if (frame.length < o + 40 || frame[o] >> 4 !== 6) return null;
    ttl = frame[o + 7];
    src = ip6(frame, o + 8);
    dst = ip6(frame, o + 24);
    let next = frame[o + 6];
    let p = o + 40;
    // Extension headers: hop-by-hop, routing, destination options, fragment, authentication.
    for (let i = 0; i < 6 && (next === 0 || next === 43 || next === 60 || next === 44 || next === 51); i++) {
      if (p + 8 > frame.length) return null;
      if (next === 44) {
        frag = true;
        if ((((frame[p + 2] << 8) | frame[p + 3]) & 0xfff8) !== 0) later = true;
        next = frame[p];
        p += 8;
      } else {
        const n = frame[p];
        p += next === 51 ? (frame[p + 1] + 2) * 4 : (frame[p + 1] + 1) * 8;
        next = n;
      }
    }
    protoNum = next === 58 ? 1 : next;
    l4 = p;
    const plen = (frame[o + 4] << 8) | frame[o + 5];
    ipEnd = Math.min(frame.length, o + 40 + plen);
    totalPayload = Math.max(0, o + 40 + plen - p);
  }

  if (later) {
    // Later fragments carry no transport header. Keep them as bare packets so fragment floods are visible, but never read ports from them.
    const pr: Proto = protoNum === 6 ? "tcp" : protoNum === 17 ? "udp" : protoNum === 1 ? "icmp" : "udp";
    return { ts, src, dst, sport: 0, dport: 0, proto: pr, len: wireLen, flags: 0, ttl, payloadLen: Math.max(0, totalPayload), frag: true, ...tag };
  }

  let sport = 0;
  let dport = 0;
  let flags = 0;
  let payload = 0;
  let extra: Partial<Packet> = {};
  if (protoNum === 6) {
    if (ipEnd < l4 + 20) return null;
    proto = "tcp";
    sport = (frame[l4] << 8) | frame[l4 + 1];
    dport = (frame[l4 + 2] << 8) | frame[l4 + 3];
    const dataOff = (frame[l4 + 12] >> 4) * 4;
    if (dataOff < 20) return null;
    flags = frame[l4 + 13] & 0x3f;
    payload = Math.max(0, totalPayload - dataOff);
    const ps = l4 + dataOff;
    const seq = ((frame[l4 + 4] << 24) | (frame[l4 + 5] << 16) | (frame[l4 + 6] << 8) | frame[l4 + 7]) >>> 0;
    const ack = ((frame[l4 + 8] << 24) | (frame[l4 + 9] << 16) | (frame[l4 + 10] << 8) | frame[l4 + 11]) >>> 0;
    extra = { seq, ack, poff: ps };
    if (payload > 0 && ps < ipEnd) {
      if (looksLikeClientHello(frame, ps, ipEnd)) {
        try {
          const h = parseClientHello(frame, ps, ipEnd);
          extra.tls = { ja4: ja4(h), ...(h.sni ? { sni: h.sni } : {}), ...(h.alpn[0] ? { alpn: h.alpn[0] } : {}) };
        } catch {
          // Truncated by the capture's snaplen: keep the packet, skip the fingerprint.
        }
      } else {
        const http = parseHttpRequest(frame, ps, ipEnd);
        if (http) extra.http = { method: http.method, ...(http.host ? { host: http.host } : {}), ...(http.ua ? { ua: http.ua } : {}), ...(http.cookieLen !== undefined ? { cookieLen: http.cookieLen, cookie: http.cookie } : {}), ...(http.xff ? { xff: http.xff } : {}) };
        const cred = findCleartextCred(frame, ps, ipEnd, dport, http);
        if (cred) extra.cred = cred;
        else if (dport === 23 && payload > 0 && payload < 64) {
          // Telnet sends one keystroke per packet; a login shows as short packets after a "login:" prompt. Flagged by the detector, not here.
        }
      }
    }
  } else if (protoNum === 17) {
    if (ipEnd < l4 + 8) return null;
    proto = "udp";
    sport = (frame[l4] << 8) | frame[l4 + 1];
    dport = (frame[l4 + 2] << 8) | frame[l4 + 3];
    payload = Math.max(0, ((frame[l4 + 4] << 8) | frame[l4 + 5]) - 8);
    extra.poff = l4 + 8;
    const svc = dport === 53 || sport === 53 ? "dns" : dport === 5353 || sport === 5353 ? "mdns" : dport === 5355 || sport === 5355 ? "llmnr" : null;
    if (svc) {
      const d = parseDns(frame, l4 + 8, ipEnd);
      if (d) {
        extra.dns = { response: d.response, rcode: d.rcode, ...(d.qtype !== undefined ? { qtype: d.qtype } : {}), answers: d.answers, service: svc };
        if (d.qname && svc === "dns") extra.dnsQuery = d.qname;
        else if (d.qname) extra.dnsQuery = d.qname;
      }
    } else if (dport === 137 || sport === 137) {
      if (ipEnd >= l4 + 8 + 12) extra.nbns = { response: (frame[l4 + 8 + 2] & 0x80) !== 0 };
    } else if ((dport === 443 || sport === 443) && ipEnd > l4 + 8 + 5 && (frame[l4 + 8] & 0xc0) === 0xc0) {
      extra.quic = true;
    }
  } else if (protoNum === 1) {
    proto = "icmp";
    payload = Math.max(0, totalPayload - 8);
    const type = frame[l4];
    const code = frame[l4 + 1];
    const pStart = l4 + 8;
    if (ipEnd >= pStart && (type === 8 || type === 0 || type === 128 || type === 129)) {
      const end = Math.min(ipEnd, pStart + 512);
      extra.icmp = { type, code, entropy: byteEntropy(frame, pStart, end), standard: standardPingPayload(frame, pStart, end) };
    } else if (ipEnd > l4) extra.icmp = { type, code, entropy: 0, standard: true };
  } else return null;

  const out: Packet = { ts, src, dst, sport, dport, proto, len: wireLen, flags, ttl, payloadLen: payload, ...extra, ...tag };
  if (frag) out.frag = true;
  return out;
}
