/**
 * Public captures from the Wireshark sample-captures wiki, run through the same engine as everything else.
 * The files are not kept in this repository (their licence is not stated); `fetch-real.mjs` downloads them.
 * What each one is comes from the wiki's own description. This list was written after a first look at what the engine raised, so it is not blind.
 */
export const WIKI = "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures";

export type Real = {
  file: string;
  /** Where to download it, relative to WIKI. nmap captures sit inside NMap-Captures.zip. */
  zip?: string;
  /** What the source says it contains, in its words. */
  says: string;
  /** The alert type a person would expect, or null when nothing is described as an attack. */
  expect: string | null;
};

export const REAL: Real[] = [
  { file: "nmap_standard_scan", zip: "NMap-Captures.zip", says: "nmap with default settings against one host", expect: "port_scan" },
  { file: "nmap_OS_scan", zip: "NMap-Captures.zip", says: "nmap OS detection scan", expect: "port_scan" },
  { file: "nmap_OS_scan_succesful", zip: "NMap-Captures.zip", says: "nmap OS detection scan that found a match", expect: "port_scan" },
  { file: "nmap_ACK_scan_on_port_80", zip: "NMap-Captures.zip", says: "nmap ACK scan of one port", expect: "port_scan" },
  { file: "nmap_ACK_scan_on_port_80_2", zip: "NMap-Captures.zip", says: "nmap ACK scan of one port, fragmented, with a spoofed source", expect: "port_scan" },
  { file: "nmap_zombie_scan", zip: "NMap-Captures.zip", says: "nmap idle (zombie) scan", expect: "port_scan" },
  { file: "dns-remoteshell.pcap", says: "a remote shell riding on the DNS port", expect: "any" },
  { file: "telnet-raw.pcap", says: "a Telnet session that starts at a login prompt", expect: "cleartext_creds" },
  { file: "arp-storm.pcap", says: "more than 20 ARP requests a second on a cable modem link", expect: null },
  { file: "dns.cap", says: "ordinary DNS lookups", expect: null },
  { file: "http_gzip.cap", says: "one gzip-compressed web page", expect: null },
  { file: "nb6-http.pcap", says: "ordinary web traffic", expect: null },
  { file: "http2-16-ssl.pcapng", says: "an HTTP/2 session over TLS", expect: null },
];
