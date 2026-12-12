import type { Alert } from "../types";

/** What a person can paste to act on an alert. Every value that goes into a command is checked first. */
export type Remediation = {
  /** A Wireshark display filter that shows the same packets. */
  wireshark: string;
  /** A Suricata or Snort rule that would alert on it. */
  suricata: string;
  /** An nftables rule that blocks it, or an empty string when blocking does not fit. */
  nft: string;
  /** The same for ufw. */
  ufw: string;
  /** A DNS sinkhole line (dnsmasq), for alerts about a domain. */
  sinkhole: string;
  /** Plain steps that no command can do for you. */
  steps: string[];
};

const V4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const V6 = /^[0-9a-f:]{2,39}$/i;
const MAC = /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$/i;
const isIp = (s: string) => V4.test(s) || (s.includes(":") && V6.test(s));
const family = (ip: string) => (ip.includes(":") ? "ip6" : "ip");

/** Splits "10.0.0.5:443", "*:445", "example.net", "DNS resolver" into the parts that can be trusted. */
export function target(a: Alert): { srcIp?: string; dstIp?: string; port?: number; domain?: string; mac?: string } {
  const out: ReturnType<typeof target> = {};
  if (isIp(a.src)) out.srcIp = a.src;
  else if (MAC.test(a.src)) out.mac = a.src.toLowerCase();
  const m = /^(.*):(\d{1,5})$/.exec(a.dst);
  const host = m && (V4.test(m[1]) || m[1] === "*") ? m[1] : a.dst;
  if (m && (V4.test(m[1]) || m[1] === "*")) {
    const port = Number(m[2]);
    if (port > 0 && port < 65536) out.port = port;
  }
  if (V4.test(host)) out.dstIp = host;
  else if (isIp(host)) out.dstIp = host;
  else if (DOMAIN.test(host)) out.domain = host.toLowerCase();
  if (!out.domain && typeof a.evidence.domain === "string" && DOMAIN.test(a.evidence.domain)) out.domain = a.evidence.domain.toLowerCase();
  if (a.type === "dns_tunnel" && DOMAIN.test(a.dst)) out.domain = a.dst.toLowerCase();
  const eport = Number(a.evidence.port);
  if (!out.port && eport > 0 && eport < 65536) out.port = eport;
  return out;
}

/** A Suricata message must not hold quotes, semicolons or backslashes. */
const clean = (s: string) => s.replace(/[^A-Za-z0-9 .,:/_-]/g, " ").replace(/\s+/g, " ").trim().slice(0, 100);

/** A stable rule id in the range Suricata keeps for local rules (1,000,000 and up). */
const sid = (a: Alert) => {
  let h = 0;
  for (const ch of `${a.type}|${a.src}|${a.dst}`) h = (Math.imul(h, 31) + ch.charCodeAt(0)) >>> 0;
  return 3_000_000 + (h % 900_000);
};

export function remediation(a: Alert): Remediation {
  const t = target(a);
  const msg = `PacketEye ${clean(a.title)}`;
  const id = sid(a);
  const steps: string[] = [];
  let wireshark = "";
  let suricata = "";
  let nft = "";
  let ufw = "";
  let sinkhole = "";
  const ipf = (ip: string) => (ip.includes(":") ? "ipv6" : "ip");
  const addr = (ip: string, side: "src" | "dst") => `${ipf(ip)}.${side} == ${ip}`;

  const proto = (): "tcp" | "udp" => (a.type === "dns_tunnel" || a.type === "dga" || a.type === "fast_flux" ? "udp" : "tcp");
  const block = (dir: "input" | "forward" | "output") => {
    if (t.srcIp && t.dstIp && t.port) nft = `nft add rule inet filter ${dir} ${family(t.srcIp)} saddr ${t.srcIp} ${family(t.dstIp)} daddr ${t.dstIp} ${proto()} dport ${t.port} drop`;
    else if (t.srcIp && t.dstIp) nft = `nft add rule inet filter ${dir} ${family(t.srcIp)} saddr ${t.srcIp} ${family(t.dstIp)} daddr ${t.dstIp} drop`;
    else if (t.srcIp) nft = `nft add rule inet filter ${dir} ${family(t.srcIp)} saddr ${t.srcIp} drop`;
    else if (t.dstIp) nft = `nft add rule inet filter ${dir} ${family(t.dstIp)} daddr ${t.dstIp} drop`;
    if (t.srcIp && t.dstIp) ufw = `ufw deny from ${t.srcIp} to ${t.dstIp}${t.port ? ` port ${t.port} proto ${proto()}` : ""}`;
    else if (t.srcIp) ufw = `ufw deny from ${t.srcIp}`;
    else if (t.dstIp) ufw = `ufw deny from ${t.dstIp}`;
  };
  const rule = (kw: string, opts: string, src = t.srcIp ?? "any", dst = t.dstIp ?? "any", port: string | number = t.port ?? "any") => `alert ${kw} ${src} any -> ${dst} ${port} (msg:"${msg}"; ${opts}sid:${id}; rev:1;)`;

  switch (a.type) {
    case "beaconing":
    case "tls_fingerprint":
    case "anomaly": {
      wireshark = t.srcIp && t.dstIp ? `${addr(t.srcIp, "src")} && ${addr(t.dstIp, "dst")}${t.port ? ` && tcp.port == ${t.port}` : ""}` : t.srcIp ? addr(t.srcIp, "src") : "tcp.flags.syn == 1";
      const ja4 = typeof a.evidence.ja4 === "string" && /^[a-z0-9_]{20,40}$/.test(a.evidence.ja4) ? a.evidence.ja4 : "";
      suricata = ja4 ? rule("tls", `ja4.hash; content:"${ja4}"; `) : rule("tcp", "flow:to_server; ");
      block("forward");
      steps.push(`Find the program on ${a.src} that opens this connection and check whether it should.`, "Look at the timing in the chart: a program that calls out like clockwork is usually not a person.");
      break;
    }
    case "port_scan":
    case "host_sweep":
    case "lateral_sweep":
    case "syn_flood":
    case "brute_force": {
      wireshark = t.srcIp ? `${addr(t.srcIp, "src")} && tcp.flags.syn == 1 && tcp.flags.ack == 0${t.port ? ` && tcp.dstport == ${t.port}` : ""}` : "tcp.flags.syn == 1 && tcp.flags.ack == 0";
      suricata = rule("tcp", `flow:to_server; flags:S,12; threshold:type both, track by_src, count 20, seconds 15; `, t.srcIp ?? "any", "any", t.port ?? "any");
      if (t.srcIp) nft = `nft add rule inet filter input ${family(t.srcIp)} saddr ${t.srcIp} drop`;
      if (t.srcIp) ufw = `ufw deny from ${t.srcIp}`;
      steps.push(a.type === "lateral_sweep" ? `Isolate ${a.src}: a workstation sweeping other machines is likely compromised.` : `Check whether ${a.src} is meant to scan (a vulnerability scanner, for example). If not, block it and look for how it got in.`);
      break;
    }
    case "dns_tunnel":
    case "dga":
    case "fast_flux": {
      const d = t.domain;
      wireshark = d ? `dns.qry.name contains "${d}"${t.srcIp ? ` && ${addr(t.srcIp, "src")}` : ""}` : t.srcIp ? `dns && ${addr(t.srcIp, "src")}` : "dns";
      suricata = d ? `alert dns ${t.srcIp ?? "any"} any -> any any (msg:"${msg}"; dns.query; content:"${d}"; nocase; endswith; sid:${id}; rev:1;)` : `alert dns ${t.srcIp ?? "any"} any -> any any (msg:"${msg}"; dns.query; sid:${id}; rev:1;)`;
      if (d) sinkhole = `address=/${d}/0.0.0.0`;
      if (t.srcIp) nft = `nft add rule inet filter forward ${family(t.srcIp)} saddr ${t.srcIp} udp dport 53 drop`;
      steps.push(`Find the process on ${a.src} that makes these lookups.`, d ? `Add ${d} to your DNS blocklist and check who else asked for it.` : "Make the resolver log queries so the names can be reviewed.");
      break;
    }
    case "arp_spoof":
    case "name_poisoning": {
      const mac = t.mac;
      wireshark = a.type === "arp_spoof" ? (mac ? `arp.src.hw_mac == ${mac}` : "arp.duplicate-address-detected || arp.isgratuitous") : t.srcIp ? `(udp.port == 5355 || udp.port == 137) && ${addr(t.srcIp, "src")}` : "udp.port == 5355 || udp.port == 137";
      suricata = a.type === "arp_spoof" ? "" : rule("udp", "", t.srcIp ?? "any", "any", 5355);
      steps.push(a.type === "arp_spoof" ? "Turn on dynamic ARP inspection on the switch, or pin the gateway's address in a static ARP entry on important machines." : "Turn off LLMNR and NetBIOS name lookups on the network (a group policy does it) so nothing can be tricked into answering them.", `Find the machine behind ${a.src} on the switch port table and unplug it from the network.`);
      if (t.srcIp && a.type === "name_poisoning") {
        nft = `nft add rule inet filter input ${family(t.srcIp)} saddr ${t.srcIp} drop`;
        ufw = `ufw deny from ${t.srcIp}`;
      }
      break;
    }
    case "cleartext_creds": {
      wireshark = t.srcIp && t.dstIp ? `${addr(t.srcIp, "src")} && ${addr(t.dstIp, "dst")}${t.port ? ` && tcp.port == ${t.port}` : ""}` : "http.authorization || ftp.request.command == \"PASS\"";
      suricata = rule("tcp", `flow:to_server,established; ${a.evidence.kind === "http-basic" ? 'http.header; content:"Authorization|3a| Basic"; nocase; ' : 'content:"PASS "; depth:5; '}`);
      steps.push(`Treat the account ${typeof a.evidence.user === "string" ? clean(a.evidence.user) : ""} as exposed and change its password.`, "Move the service to a protected version (HTTPS, SFTP, SSH) so passwords are no longer readable on the wire.");
      break;
    }
    case "icmp_tunnel": {
      wireshark = t.srcIp ? `${t.srcIp.includes(":") ? "icmpv6" : "icmp"} && ${addr(t.srcIp, "src")} && data.len > 16` : "icmp && data.len > 16";
      suricata = rule("icmp", "itype:8; dsize:>16; threshold:type both, track by_src, count 8, seconds 60; ", t.srcIp ?? "any", t.dstIp ?? "any", "any");
      if (t.srcIp && t.dstIp) nft = `nft add rule inet filter forward ${family(t.srcIp)} saddr ${t.srcIp} ${family(t.dstIp)} daddr ${t.dstIp} ${t.srcIp.includes(":") ? "icmpv6" : "icmp"} type echo-request drop`;
      steps.push("Allow ping only to the few addresses that need it, and cap its packet size at the firewall.");
      break;
    }
    case "http_covert": {
      wireshark = t.srcIp ? `${addr(t.srcIp, "src")} && http.cookie` : "http.cookie";
      suricata = rule("http", `flow:to_server; http.cookie; dsize:>40; threshold:type both, track by_src, count 6, seconds 300; `, t.srcIp ?? "any", "any", "any");
      block("forward");
      steps.push("Check what is on the other end of the web address and whether the machine has any reason to talk to it.");
      break;
    }
    case "fragment_evasion": {
      wireshark = t.srcIp ? `${addr(t.srcIp, "src")} && ip.flags.mf == 1 || ip.frag_offset > 0` : "ip.flags.mf == 1 || ip.frag_offset > 0";
      suricata = rule("ip", "fragbits:M; ", t.srcIp ?? "any", t.dstIp ?? "any", "any");
      steps.push("Make the firewall reassemble fragments before it applies its rules.");
      break;
    }
    case "rule": {
      wireshark = t.srcIp ? addr(t.srcIp, "src") : "";
      steps.push("Open the rule in the Rules page to see what it matches.");
      break;
    }
  }
  if (a.type !== "rule" && !nft) block("forward");
  return { wireshark, suricata, nft, ufw, sinkhole, steps };
}
