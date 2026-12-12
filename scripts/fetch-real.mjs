/* global process, fetch, console, setTimeout, TextDecoder */
// Downloads the public captures that `npm run rigor` can measure: node scripts/fetch-real.mjs <empty folder>
import { mkdirSync, writeFileSync, readdirSync } from "node:fs";
import { inflateRawSync } from "node:zlib";
import { join, basename } from "node:path";
const dir = process.argv[2];
if (!dir) throw new Error("Give an empty folder to download into.");
mkdirSync(dir, { recursive: true });
if (readdirSync(dir).length) throw new Error("That folder is not empty.");
const base = "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures";
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const get = async (name) => {
  for (let tries = 0; tries < 6; tries++) {
    const r = await fetch(`${base}/${name}`);
    if (r.ok) return new Uint8Array(await r.arrayBuffer());
    if (r.status !== 429) throw new Error(`${name}: ${r.status}`);
    await wait(4000 * (tries + 1));
  }
  throw new Error(`${name}: the site kept refusing, try again in a minute`);
};
/** Reads a zip made of plain files, stored or deflated. Names are reduced to their last part. */
function unzip(zip, into) {
  const v = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  for (let o = 0; o + 30 < zip.length && v.getUint32(o, true) === 0x04034b50; ) {
    const method = v.getUint16(o + 8, true), size = v.getUint32(o + 18, true), nameLen = v.getUint16(o + 26, true), extra = v.getUint16(o + 28, true);
    const name = new TextDecoder().decode(zip.subarray(o + 30, o + 30 + nameLen));
    const start = o + 30 + nameLen + extra;
    const body = zip.subarray(start, start + size);
    if (!name.endsWith("/") && !/^(README|\.)/.test(basename(name))) writeFileSync(join(into, basename(name)), method === 8 ? inflateRawSync(body) : body);
    o = start + size;
  }
}
for (const f of ["dns-remoteshell.pcap", "telnet-raw.pcap", "arp-storm.pcap", "dns.cap", "http_gzip.cap", "nb6-http.pcap", "http2-16-ssl.pcapng"]) {
  writeFileSync(join(dir, f), await get(f));
  await wait(800);
}
unzip(await get("NMap-Captures.zip"), dir);
console.log(readdirSync(dir).length, "files");
