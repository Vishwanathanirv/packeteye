export type Proto = "tcp" | "udp" | "icmp" | "arp";

export const TCP = { FIN: 0x01, SYN: 0x02, RST: 0x04, PSH: 0x08, ACK: 0x10 } as const;

/** A decoded IPv4 packet, reduced to what detection needs. */
export type Packet = {
  ts: number; // epoch ms (fractional)
  src: string;
  dst: string;
  sport: number;
  dport: number;
  proto: Proto;
  len: number; // bytes on the wire
  flags: number; // TCP flags, 0 otherwise
  ttl: number;
  dnsQuery?: string;
  /** Present on packets that carry a TLS ClientHello. */
  tls?: { ja4: string; sni?: string; alpn?: string; client?: string };
  payloadLen: number;
  /** 1-based position of the frame in the capture. Alerts point back to these. */
  no?: number;
  /** Where the frame's bytes start in the capture file, and how many were stored. */
  off?: number;
  caplen?: number;
  /** Link-layer type of the interface that captured it. */
  link?: number;
  /** Offset of the transport payload inside the frame (TCP and UDP), for stream reassembly. */
  poff?: number;
  /** TCP sequence and acknowledgement numbers. */
  seq?: number;
  ack?: number;
  /** DNS, mDNS or LLMNR message summary. */
  dns?: { response: boolean; rcode: number; qtype?: number; answers: { type: number; ttl: number; data: string }[]; service?: "dns" | "mdns" | "llmnr" };
  /** NetBIOS name service: only whether it is a response. */
  nbns?: { response: boolean };
  icmp?: { type: number; code: number; entropy: number; standard: boolean };
  http?: { method: string; host?: string; ua?: string; cookieLen?: number; cookie?: string; xff?: string };
  /** A cleartext login. The secret is never kept, only its length as stars. */
  cred?: { kind: "http-basic" | "ftp" | "telnet"; user: string; port: number; masked: string };
  arp?: { op: number; sha: string; spa: string; tha: string; tpa: string };
  /** IP fragment (first or later). */
  frag?: boolean;
  /** QUIC long-header packet on UDP. The Initial's contents are encrypted and are not read. */
  quic?: boolean;
  /** Only set by the lab generator, so frames can carry real bytes. Never kept by the dissector. */
  payload?: Uint8Array;
};

export type Flow = {
  id: string;
  src: string;
  dst: string;
  sport: number;
  dport: number;
  proto: Proto;
  start: number;
  last: number;
  packets: number;
  bytes: number;
  fwdPackets: number;
  bwdPackets: number;
  fwdBytes: number;
  bwdBytes: number;
  syn: number;
  synAck: number;
  ack: number;
  rst: number;
  fin: number;
  /** True once the three-way handshake completed. */
  established: boolean;
  /** Frame numbers of the first packets of the flow and the latest one, for alerts to point at. */
  nos?: number[];
  lastNo?: number;
  /** Running sums for packet-size spread and the evenness of packet timing. */
  szSum2?: number;
  gapN?: number;
  gapSum?: number;
  gapSum2?: number;
};

export type Severity = "low" | "medium" | "high" | "critical";

export type Mitre = { id: string; name: string; tactic: string };

export type AlertType = "port_scan" | "host_sweep" | "syn_flood" | "brute_force" | "dns_tunnel" | "beaconing" | "anomaly" | "tls_fingerprint" | "rule" | "dga" | "fast_flux" | "arp_spoof" | "name_poisoning" | "lateral_sweep" | "cleartext_creds" | "icmp_tunnel" | "http_covert" | "fragment_evasion";

export type Alert = {
  id: string;
  type: AlertType;
  severity: Severity;
  title: string;
  description: string;
  src: string;
  dst: string;
  firstSeen: number;
  lastSeen: number;
  count: number;
  mitre: Mitre;
  evidence: Record<string, number | string>;
  /** Frame numbers that show the behaviour: the first few and the last few. At least one. */
  frames?: number[];
  /** Data behind a chart on the alert card: how often each gap length occurred, or which features drove a score. */
  series?: { kind: "intervals"; bins: { fromMs: number; toMs: number; count: number }[]; periodMs: number } | { kind: "drivers"; items: { label: string; share: number }[] };
};

export const MITRE: Record<AlertType, Mitre> = {
  port_scan: { id: "T1046", name: "Network Service Discovery", tactic: "Discovery" },
  host_sweep: { id: "T1018", name: "Remote System Discovery", tactic: "Discovery" },
  syn_flood: { id: "T1498.001", name: "Network Denial of Service: Direct Network Flood", tactic: "Impact" },
  brute_force: { id: "T1110.001", name: "Brute Force: Password Guessing", tactic: "Credential Access" },
  dns_tunnel: { id: "T1071.004", name: "Application Layer Protocol: DNS", tactic: "Command and Control" },
  beaconing: { id: "T1071.001", name: "Application Layer Protocol: Web Protocols (beaconing)", tactic: "Command and Control" },
  anomaly: { id: "TA0011", name: "Unusual flow (unsupervised)", tactic: "Command and Control / Exfiltration" },
  tls_fingerprint: { id: "T1573", name: "Encrypted Channel", tactic: "Command and Control" },
  rule: { id: "-", name: "Signature match", tactic: "Detection rule" },
  dga: { id: "T1568.002", name: "Dynamic Resolution: Domain Generation Algorithms", tactic: "Command and Control" },
  fast_flux: { id: "T1568.001", name: "Dynamic Resolution: Fast Flux DNS", tactic: "Command and Control" },
  arp_spoof: { id: "T1557.002", name: "Adversary-in-the-Middle: ARP Cache Poisoning", tactic: "Credential Access" },
  name_poisoning: { id: "T1557.001", name: "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning", tactic: "Credential Access" },
  lateral_sweep: { id: "T1021", name: "Remote Services (SMB, RDP sweep)", tactic: "Lateral Movement" },
  cleartext_creds: { id: "T1040", name: "Network Sniffing: credentials in cleartext", tactic: "Credential Access" },
  icmp_tunnel: { id: "T1095", name: "Non-Application Layer Protocol (ICMP tunnel)", tactic: "Command and Control" },
  http_covert: { id: "T1071.001", name: "Web Protocols: data hidden in HTTP headers", tactic: "Exfiltration" },
  fragment_evasion: { id: "T1599", name: "Fragmented traffic to slip past inspection", tactic: "Defense Evasion" },
};
