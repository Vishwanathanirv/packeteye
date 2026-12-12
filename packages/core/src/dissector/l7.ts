/** Application-layer parsers. Every one of them is bounds-checked: a hostile packet gives `undefined`, never an exception. */

export type DnsAnswer = { type: number; ttl: number; data: string };
export type DnsMessage = { id: number; response: boolean; rcode: number; qname?: string; qtype?: number; answers: DnsAnswer[] };

const MAX_NAME = 255;

/** Reads a (possibly compressed) name starting at `p`. Returns the name and the offset just after it. */
function readName(b: Uint8Array, base: number, p: number, end: number): { name: string; next: number } | undefined {
  const labels: string[] = [];
  let next = -1;
  let total = 0;
  for (let hops = 0, guard = 0; guard < 128; guard++) {
    if (p >= end) return;
    const len = b[p];
    if (len === 0) return { name: labels.join(".").toLowerCase(), next: next < 0 ? p + 1 : next };
    if ((len & 0xc0) === 0xc0) {
      if (p + 1 >= end) return;
      if (next < 0) next = p + 2;
      if (++hops > 8) return;
      const to = base + (((len & 0x3f) << 8) | b[p + 1]);
      if (to >= p || to >= end) return; // pointers only go backwards: no loops
      p = to;
      continue;
    }
    if ((len & 0xc0) !== 0) return;
    if (p + 1 + len > end) return;
    total += len + 1;
    if (total > MAX_NAME) return;
    let s = "";
    for (let i = 0; i < len; i++) {
      const c = b[p + 1 + i];
      s += c >= 0x21 && c <= 0x7e ? String.fromCharCode(c) : "?";
    }
    labels.push(s);
    p += 1 + len;
  }
  return;
}

/** Parses a DNS message: header, the first question, and up to 16 answers (A, AAAA, CNAME, TXT summarised). */
export function parseDns(b: Uint8Array, off: number, end: number): DnsMessage | undefined {
  if (end - off < 12) return;
  const flags = (b[off + 2] << 8) | b[off + 3];
  const qd = (b[off + 4] << 8) | b[off + 5];
  const an = (b[off + 6] << 8) | b[off + 7];
  const msg: DnsMessage = { id: (b[off] << 8) | b[off + 1], response: (flags & 0x8000) !== 0, rcode: flags & 0x0f, answers: [] };
  let p = off + 12;
  if (qd >= 1) {
    const q = readName(b, off, p, end);
    if (!q || q.next + 4 > end) return msg.response || q ? msg : undefined;
    msg.qname = q.name || undefined;
    msg.qtype = (b[q.next] << 8) | b[q.next + 1];
    p = q.next + 4;
    for (let i = 1; i < Math.min(qd, 4); i++) {
      const extra = readName(b, off, p, end);
      if (!extra) return msg;
      p = extra.next + 4;
    }
  }
  for (let i = 0; i < Math.min(an, 16) && p < end; i++) {
    const n = readName(b, off, p, end);
    if (!n || n.next + 10 > end) break;
    const type = (b[n.next] << 8) | b[n.next + 1];
    const ttl = ((b[n.next + 4] << 24) | (b[n.next + 5] << 16) | (b[n.next + 6] << 8) | b[n.next + 7]) >>> 0;
    const rdlen = (b[n.next + 8] << 8) | b[n.next + 9];
    const d = n.next + 10;
    if (d + rdlen > end) break;
    let data = "";
    if (type === 1 && rdlen === 4) data = `${b[d]}.${b[d + 1]}.${b[d + 2]}.${b[d + 3]}`;
    else if (type === 28 && rdlen === 16) data = Array.from({ length: 8 }, (_, k) => ((b[d + 2 * k] << 8) | b[d + 2 * k + 1]).toString(16)).join(":");
    else if (type === 5) data = readName(b, off, d, d + rdlen)?.name ?? "";
    else if (type === 16) data = `txt:${rdlen}`;
    msg.answers.push({ type, ttl, data });
    p = d + rdlen;
  }
  return msg;
}

export type HttpInfo = { method: string; host?: string; ua?: string; cookieLen?: number; cookie?: string; xff?: string; basicUser?: string; basicLen?: number };

const METHODS = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "];

function latin(b: Uint8Array, a: number, z: number): string {
  let s = "";
  for (let i = a; i < z; i++) s += String.fromCharCode(b[i]);
  return s;
}

/** Reads an HTTP/1.x request head (at most 4 KB). Passwords are never kept: only the user name and a length. */
export function parseHttpRequest(b: Uint8Array, off: number, end: number): HttpInfo | undefined {
  if (end - off < 16) return;
  const probe = latin(b, off, Math.min(end, off + 8));
  const method = METHODS.find((m) => probe.startsWith(m));
  if (!method) return;
  const head = latin(b, off, Math.min(end, off + 4096));
  const stop = head.indexOf("\r\n\r\n");
  const lines = (stop >= 0 ? head.slice(0, stop) : head).split("\r\n").slice(1, 40);
  const info: HttpInfo = { method: method.trim() };
  for (const line of lines) {
    const i = line.indexOf(":");
    if (i < 1) continue;
    const k = line.slice(0, i).toLowerCase();
    const v = line.slice(i + 1).trim();
    if (k === "host") info.host = v.slice(0, 253).toLowerCase();
    else if (k === "user-agent") info.ua = v.slice(0, 200);
    else if (k === "cookie") {
      info.cookieLen = v.length;
      info.cookie = v.slice(0, 200);
    } else if (k === "x-forwarded-for") info.xff = v.slice(0, 200);
    else if (k === "authorization" && /^basic\s/i.test(v)) {
      try {
        const dec = atob(v.slice(6).trim());
        const c = dec.indexOf(":");
        if (c > 0) {
          info.basicUser = dec.slice(0, c).slice(0, 64);
          info.basicLen = dec.length - c - 1;
        }
      } catch {
        // not base64: ignore
      }
    }
  }
  return info;
}

export type Cred = { kind: "http-basic" | "ftp" | "telnet"; user: string; port: number; masked: string };

/** Looks for a cleartext login in a TCP payload. The secret itself is dropped at once; only its length survives, as stars. */
export function findCleartextCred(b: Uint8Array, off: number, end: number, port: number, http?: HttpInfo): Cred | undefined {
  if (http?.basicUser) return { kind: "http-basic", user: http.basicUser, port, masked: "*".repeat(Math.min(12, Math.max(4, http.basicLen ?? 8))) };
  if (end - off < 6 || end - off > 256) return;
  if (port === 21) {
    const t = latin(b, off, end);
    const m = /^PASS\s+(\S{1,64})\r?\n/i.exec(t);
    if (m) return { kind: "ftp", user: "(see USER line)", port, masked: "*".repeat(Math.min(12, Math.max(4, m[1].length))) };
    const u = /^USER\s+(\S{1,64})\r?\n/i.exec(t);
    if (u) return { kind: "ftp", user: u[1], port, masked: "" };
  }
  return;
}

/** Shannon entropy of bytes, in bits per byte. */
export function byteEntropy(b: Uint8Array, a: number, z: number): number {
  const n = z - a;
  if (n <= 0) return 0;
  const c = new Uint16Array(256);
  for (let i = a; i < z; i++) c[b[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) if (c[i]) h -= (c[i] / n) * Math.log2(c[i] / n);
  return h;
}

/** Is this the padding real ping tools use? Linux counts 0x10.. after an 8-byte timestamp; Windows repeats the alphabet. */
export function standardPingPayload(b: Uint8Array, a: number, z: number): boolean {
  const n = z - a;
  if (n === 0) return true;
  let zero = true;
  for (let i = a; i < z; i++) if (b[i] !== 0) zero = false;
  if (zero) return true;
  if (n >= 40) {
    let linux = true;
    for (let i = 8; i < n && linux; i++) if (b[a + i] !== 0x10 + ((i - 8) & 0xff)) linux = false;
    if (linux) return true;
  }
  let win = n > 0;
  for (let i = 0; i < n && win; i++) if (b[a + i] !== 0x61 + (i % 23)) win = false;
  return win;
}
