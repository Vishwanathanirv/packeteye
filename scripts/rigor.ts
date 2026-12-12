/**
 * `npm run rigor` measures the engine and writes reports/rigor.json, which the /rigor page shows.
 * Every number on that page comes from this run. The inputs it builds itself are labelled synthetic
 * in the output; nothing here is a sample of real traffic.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import {
  LAB_IDS,
  LAB_SNAP,
  LINK,
  Rng,
  alertsToCsv,
  alertsToNft,
  alertsToSarif,
  alertsToSuricata,
  alertsToWireshark,
  SUPPORTED_LINKS,
  Sensor,
  analyzeBeacon,
  decodeFrame,
  dgaScore,
  forEachFrame,
  labCapture,
  readCapture,
  trainBaseline,
  writeCapture,
  type Alert,
  type Packet,
} from "../packages/core/src/index";
import { dnsBytes } from "../packages/core/src/lab/generator";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { REAL, WIKI } from "./real-captures";

const best = (n: number, f: () => void) => {
  let b = Infinity;
  for (let i = 0; i < n; i++) {
    const t = performance.now();
    f();
    b = Math.min(b, performance.now() - t);
  }
  return b;
};
const model = trainBaseline({ seed: 99, minutes: 8 });
const run = (packets: Packet[]) => {
  const out: Alert[] = [];
  const s = new Sensor({ model, onAlert: (a, isNew) => isNew && out.push(a) });
  for (const p of packets) s.ingest(p);
  s.flows.flush();
  return out;
};
const pct = (a: number, b: number) => (b ? Math.round((a / b) * 1000) / 10 : null);

// 1. Dissector throughput, three formats, on a synthetic capture assembled from the lab traffic.
const base = [...LAB_IDS.flatMap((id) => labCapture(id, 11).packets)].sort((a, b) => a.ts - b.ts);
const formats: { name: string; bytes: Uint8Array }[] = [
  { name: "pcap, Ethernet", bytes: writeCapture(base, { format: "pcap", snap: LAB_SNAP }) },
  { name: "pcapng, Ethernet", bytes: writeCapture(base, { format: "pcapng", snap: LAB_SNAP }) },
  { name: "pcap, Linux cooked v2", bytes: writeCapture(base, { format: "pcap", link: LINK.SLL2, snap: LAB_SNAP }) },
];
const throughput = formats.map((f) => {
  let packets = 0;
  const ms = best(3, () => (packets = readCapture(f.bytes).packets.length));
  const full = best(3, () => {
    const c = readCapture(f.bytes);
    run(c.packets);
  });
  return { format: f.name, packets, megabytes: +(f.bytes.length / 1048576).toFixed(1), readMs: +ms.toFixed(1), packetsPerSec: Math.round(packets / (ms / 1000)), megabytesPerSec: +(f.bytes.length / 1048576 / (ms / 1000)).toFixed(1), withDetectionPacketsPerSec: Math.round(packets / (full / 1000)) };
});

// 2. Beacon recall across jitter, with 10% of callbacks lost. Random timing is the control.
const trials = 300;
const beaconRows = [0, 0.1, 0.2, 0.3].map((j) => {
  let hit = 0;
  for (let i = 0; i < trials; i++) {
    const r = new Rng(1000 + i + Math.round(j * 1e4));
    const period = [30_000, 60_000, 300_000][i % 3];
    const n = 30 + (i % 31);
    let t = 0;
    const times: number[] = [];
    for (let k = 0; k < n; k++) {
      t += period * (1 + (r.next() * 2 - 1) * j);
      if (!r.chance(0.1)) times.push(t);
    }
    if (analyzeBeacon(times).periodic) hit++;
  }
  return { jitterPct: Math.round(j * 100), trials, detected: hit, recallPct: pct(hit, trials) };
});
let falseBeacons = 0;
const randomTrials = 2000;
for (let i = 0; i < randomTrials; i++) {
  const r = new Rng(50_000 + i);
  const mean = [5_000, 20_000, 55_000][i % 3];
  let t = 0;
  const ts = Array.from({ length: 8 + (i % 40) }, () => (t += -Math.log(1 - r.next()) * mean));
  if (analyzeBeacon(ts).periodic) falseBeacons++;
}

// 3. DNS: generated names vs well-known names; tunnel bursts; benign office captures.
const L = "abcdefghijklmnopqrstuvwxyz0123456789";
const r1 = new Rng(77);
const random = Array.from({ length: 2000 }, () => Array.from({ length: r1.int(10, 18) }, () => L[r1.int(0, 35)]).join(""));
const words = ["table", "river", "window", "silver", "garden", "forest", "market", "letter", "orange", "bridge", "castle", "planet", "summer", "winter", "yellow", "monkey", "pocket", "button", "candle", "mirror", "ticket", "violin", "wallet", "anchor"];
const wordDga = Array.from({ length: 1000 }, () => `${words[r1.int(0, words.length - 1)]}${words[r1.int(0, words.length - 1)]}`);
const known = "google facebook wikipedia microsoft amazon netflix github stackoverflow cloudflare linkedin instagram twitter youtube spotify dropbox salesforce mozilla windowsupdate ubuntu debian openstreetmap reddit bbc nytimes apple icloud outlook office365 slack zoom atlassian paypal stripe shopify wordpress medium quora pinterest tumblr twitch whatsapp telegram discord bing yahoo duckduckgo baidu yandex ebay etsy airbnb booking expedia tripadvisor uber lyft doordash zillow indeed glassdoor coursera udemy khanacademy nasa noaa cdc who unesco python rust golang nodejs typescript kubernetes docker terraform ansible jenkins gitlab bitbucket npmjs pypi crates openai anthropic huggingface kaggle arxiv nature sciencedirect springer wiley elsevier harvard stanford mit oxford cambridge".split(" ");
const dga = { random: pct(random.filter((n) => dgaScore(n) >= 0.5).length, random.length), dictionary: pct(wordDga.filter((n) => dgaScore(n) >= 0.5).length, wordDga.length), knownNamesFlagged: pct(known.filter((n) => dgaScore(n) >= 0.5).length, known.length) };

const lookup = (ts: number, client: string, name: string, ip = "203.0.113.9"): Packet => ({ ts, src: client, dst: "203.0.113.9", sport: 40000 + (ts % 1000), dport: 53, proto: "udp", len: 90, flags: 0, ttl: 64, payloadLen: 40, payload: dnsBytes(1, name), dnsQuery: name, dns: { response: false, rcode: 0, answers: [{ type: 1, ttl: 1, data: ip }], service: "dns" } });
const tunnel = [20, 50, 100, 184].map((n) => {
  let hit = 0;
  const reps = 20;
  for (let i = 0; i < reps; i++) {
    const r = new Rng(900 + i + n);
    const pk = Array.from({ length: n }, (_, k) => lookup(1_700_000_000_000 + k * 450, "192.168.1.44", `${Array.from({ length: 48 }, () => "abcdefghijklmnopqrstuvwxyz234567"[r.int(0, 31)]).join("")}.t.exfil.example.net`));
    if (run(pk).some((a) => a.type === "dns_tunnel")) hit++;
  }
  return { queries: n, runs: reps, detected: hit, recallPct: pct(hit, reps) };
});
// Long, machine-looking names that real services use. A tunnel detector must stay quiet on them.
const cdnNames = Array.from({ length: 120 }, (_, i) => [`e${1000 + i}.a.akamaiedge.net`, `d${(i * 7919).toString(16).padStart(14, "a")}.cloudfront.net`, `r${i}---sn-${(i * 104729).toString(36)}q.googlevideo.com`, `${(i * 2654435761).toString(16)}.fastly-edge.example.net`][i % 4]);
const cdnFalse = run(cdnNames.map((n, i) => lookup(1_700_000_000_000 + i * 450, "192.168.1.31", n))).filter((a) => a.type === "dns_tunnel").length;

// 4. Benign office captures: alerts on 10 seeds of the clean lab capture. Any alert is a false alarm.
const cleanRuns = Array.from({ length: 10 }, (_, i) => {
  const c = labCapture("clean", 100 + i);
  const cap = readCapture(writeCapture(c.packets, { snap: LAB_SNAP }));
  const al = run(cap.packets);
  return { seed: 100 + i, packets: cap.packets.length, alerts: al.length, types: [...new Set(al.map((a) => a.type))] };
});

// 5. The two attack captures: do they raise what they contain?
const attackRuns = (["c2-exfil", "lateral"] as const).map((id) => {
  const c = labCapture(id, 7);
  const al = run(readCapture(writeCapture(c.packets, { snap: LAB_SNAP })).packets);
  const types = new Set(al.map((a) => a.type as string));
  return { capture: c.title, expected: c.expect, found: c.expect.filter((t) => types.has(t)), framesPresent: al.every((a) => (a.frames?.length ?? 0) >= 1) };
});

// 5b. Credential masking: the lateral lab plants a Basic login and an FTP password. Count how often they appear in every export.
const planted = ["Spring2026-lab", "Winter-2026-lab", Buffer.from("svc-backup:Spring2026-lab").toString("base64")];
const lateralAlerts = run(readCapture(writeCapture(labCapture("lateral", 7).packets, { snap: LAB_SNAP })).packets);
const exportsText = [alertsToCsv(lateralAlerts), JSON.stringify(alertsToSarif(lateralAlerts)), alertsToSuricata(lateralAlerts), alertsToNft(lateralAlerts), alertsToWireshark(lateralAlerts), JSON.stringify(lateralAlerts)];
const masking = { planted: planted.length, exports: exportsText.length, appearances: exportsText.reduce((n, t) => n + planted.filter((s) => t.includes(s)).length, 0) };

// 6. Hostile files.
const u32 = (...v: number[]) => Uint8Array.from(v.flatMap((x) => [x & 255, (x >>> 8) & 255, (x >>> 16) & 255, (x >>> 24) & 255]));
const cat = (...p: Uint8Array[]) => Uint8Array.from(p.flatMap((x) => [...x]));
const shb = (len: number) => cat(u32(0x0a0d0a0d - 0x0a0d0a0d + 0x0a0d0d0a), u32(len), u32(0x1a2b3c4d), Uint8Array.from([1, 0, 0, 0]), u32(0xffffffff, 0xffffffff));
const hostile: { name: string; bytes: Uint8Array }[] = [
  { name: "block length 0", bytes: shb(0) },
  { name: "block length 4", bytes: shb(4) },
  { name: "block length 0xFFFFFFFF", bytes: shb(0xffffffff) },
  { name: "block length not a multiple of 4", bytes: shb(30) },
  { name: "section header cut short", bytes: shb(28).subarray(0, 14) },
  { name: "pcap record claims 4 GB", bytes: cat(Uint8Array.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]), u32(0, 0, 0xffffffff, 0xffffffff)) },
  { name: "pcap, last record truncated", bytes: cat(Uint8Array.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]), u32(0, 0, 200, 200), new Uint8Array(40)) },
  { name: "random bytes", bytes: Uint8Array.from({ length: 4096 }, (_, i) => (i * 2654435761) >>> 24) },
  { name: "empty file", bytes: new Uint8Array(0) },
];
const hostileRows = hostile.map((h) => {
  let err: string | undefined;
  const ms = best(7, () => {
    const c = readCapture(h.bytes);
    err = c.error?.code;
  });
  return { name: h.name, rejected: !!err, code: err ?? null, ms: +ms.toFixed(3) };
});

// 7. Limits, each with a probe where one can be written.
const minimalIpv6 = (next: number[], tcpAt: number) => {
  const eth = new Uint8Array(14 + 40 + tcpAt + 20);
  eth.set([0x86, 0xdd], 12);
  eth[14] = 0x60;
  eth[14 + 6] = next[0];
  eth.set([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 14 + 8);
  eth.set([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 14 + 24);
  let at = 14 + 40;
  for (let i = 0; i < next.length; i++) {
    const following = next[i + 1] ?? 6;
    eth[at] = following;
    eth[at + 1] = 0;
    at += 8;
  }
  eth[14 + 4] = 0;
  eth[14 + 5] = at - 54 + 20;
  eth[at + 2] = 1;
  eth[at + 3] = 187;
  eth[at + 12] = 0x50;
  eth[at + 13] = 0x02;
  return eth;
};
const v6 = (chain: number[]) => !!decodeFrame(minimalIpv6(chain, chain.length * 8), LINK.ETHERNET, 1, 100, {});
const quicFrame = (() => {
  const p: Packet = { ts: 1, src: "192.168.1.31", dst: "151.101.1.69", sport: 50000, dport: 443, proto: "udp", len: 1242, flags: 0, ttl: 64, payloadLen: 1200, payload: Uint8Array.from([0xc3, 0, 0, 0, 1, ...new Array(1195).fill(7)]) };
  return readCapture(writeCapture([p])).packets[0];
})();
const radiotap = readCapture(Uint8Array.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 127, 0, 0, 0, ...u32(0, 0, 8, 8), ...new Array(8).fill(0)]));
let cap300k = false;
{
  const rec = cat(u32(0, 0, 14, 14), new Uint8Array(14));
  const parts = [Uint8Array.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0])];
  for (let i = 0; i < 300_001; i++) parts.push(rec);
  const big = cat(...parts.slice(0, 1), ...Array.from({ length: 1 }, () => new Uint8Array(0)));
  const buf = new Uint8Array(24 + 300_001 * rec.length);
  buf.set(parts[0]);
  for (let i = 0; i < 300_001; i++) buf.set(rec, 24 + i * rec.length);
  void big;
  const r = forEachFrame(buf, () => undefined, 300_001);
  cap300k = r.frames === 300_001;
}
const limits = [
  { id: "tls13", title: "Encrypted content is not read", detail: "TLS 1.3 hides everything after the handshake. PacketEye reads the ClientHello (names, versions, ciphers, JA4) and the timing and size of what follows, nothing else.", checked: false, result: "Stated, not probed: no code path reads bytes after the handshake. The check is the read of the source, not a test." },
  { id: "quic", title: "QUIC Initial packets are tagged, not opened", detail: "The server name inside a QUIC Initial is protected with keys derived from a public salt. PacketEye marks the packet as QUIC but does not decrypt it.", checked: true, result: `Probe: a QUIC long-header packet is tagged (${quicFrame?.quic ? "yes" : "no"}) and carries no server name (${quicFrame?.tls ? "found one" : "none"}).` },
  { id: "ipv6", title: "Long IPv6 extension-header chains are skipped", detail: "Up to a few chained extension headers are walked. A packet whose upper layer lies behind a longer chain is not decoded.", checked: true, result: `Probe: one header decoded (${v6([0])}), three headers decoded (${v6([0, 60, 60])}), eight headers decoded (${v6([0, 60, 60, 60, 60, 60, 60, 60])}).` },
  { id: "wifi", title: "Wi-Fi captures are not read", detail: "Only Ethernet, Linux cooked (v1 and v2), raw IP and loopback frames are decoded. Radiotap and 802.11 frames are counted as not read.", checked: true, result: `Probe: a Radiotap (127) capture gives ${radiotap.packets.length} packets, ${radiotap.skipped} not read, link types [${radiotap.links.join(", ")}] ${SUPPORTED_LINKS.includes(127) ? "(supported)" : "(not supported)"}.` },
  { id: "size", title: "Captures over 300,000 packets or 120 MB are refused", detail: "The page keeps every packet's summary in memory so frames can be read back. Larger captures are refused with the editcap command that splits them.", checked: true, result: `Probe: a 300,001-packet file is counted past the limit: ${cap300k ? "yes" : "no"}.` },
  { id: "vantage", title: "One capture sees one place", detail: "A capture shows only what crossed the point where it was taken. Traffic that stays on another switch port, or a span port that drops packets under load, is invisible.", checked: false, result: "Stated, not probed: this is a property of where a capture is taken, not of the code." },
  { id: "spectrum", title: "Beacons are found by interval statistics, not a periodogram", detail: "A period is recovered from the spread of gaps (median, MAD, skew), then checked against how likely random timing would be to fit. The table above shows what that recovers at each jitter level.", checked: true, result: `Measured recall at 30% jitter with 10% loss: ${beaconRows[3].recallPct}%.` },
];

// 9. Real public captures, when a folder of them is given: REAL_CAPS=<folder> npm run rigor
const realDir = process.env.REAL_CAPS;
const real = realDir
  ? REAL.map((c) => {
      const path = `${realDir}/${c.file}`;
      if (!existsSync(path)) throw new Error(`Missing ${path}. Run: node scripts/fetch-real.mjs <folder>`);
      const bytes = new Uint8Array(readFileSync(path));
      const cap = readCapture(bytes);
      const alerts = run(cap.packets);
      const types = [...new Set(alerts.map((a) => a.type))];
      const hit = c.expect === null ? null : c.expect === "any" ? alerts.length > 0 : types.includes(c.expect);
      return {
        file: c.file,
        sha256: createHash("sha256").update(bytes).digest("hex").slice(0, 16),
        bytes: bytes.length,
        packets: cap.packets.length,
        says: c.says,
        expected: c.expect,
        raised: types,
        result: c.expect === null ? (alerts.length ? "false alarm" : "clean") : hit ? "found" : "missed",
        extra: c.expect && c.expect !== "any" ? types.filter((t) => t !== c.expect) : [],
      };
    })
  : null;

const out = {
  generatedAt: new Date().toISOString(),
  runtime: "Node.js, one thread",
  realCaptures: real
    ? { source: "Wireshark sample-captures wiki", url: WIKI, note: "Public files, not included in this repository because their licence is not stated. What each is, and the alert expected, is in scripts/real-captures.ts, taken from the wiki's own description; it was written after a first look at what the engine raised, so it is not blind.", rows: real }
    : null,
  inputs: "Synthetic. Every capture here is generated by the same lab generator the page offers, from private and documentation address ranges. Word lists are typed in by hand. Nothing is a sample of real traffic.",
  throughput,
  beacon: { lossPct: 10, rows: beaconRows, randomTiming: { trials: randomTrials, flagged: falseBeacons, falsePositivePct: pct(falseBeacons, randomTrials) } },
  dns: { dga, tunnel, cdnLookalikes: { queries: cdnNames.length, falseTunnelAlerts: cdnFalse }, wordCount: known.length },
  benign: { runs: cleanRuns, totalAlerts: cleanRuns.reduce((n, r) => n + r.alerts, 0) },
  attacks: attackRuns,
  masking,
  hostile: { rows: hostileRows, slowestMs: Math.max(...hostileRows.map((r) => r.ms)), allRejected: hostileRows.every((r) => r.rejected) },
  limits,
};
mkdirSync("reports", { recursive: true });
writeFileSync("reports/rigor.json", JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify({ throughput: out.throughput.map((t) => `${t.format}: ${t.packetsPerSec} pkt/s, ${t.megabytesPerSec} MB/s`), beacon: out.beacon, dns: out.dns, benign: out.benign.totalAlerts, attacks: out.attacks, hostile: { slowestMs: out.hostile.slowestMs, allRejected: out.hostile.allRejected, rows: out.hostile.rows.filter((r) => !r.rejected || r.ms > 5) }, limits: out.limits.map((l) => l.result) }, null, 1));
