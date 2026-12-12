import { describe, expect, it } from "vitest";
import { LAB_IDS, Sensor, alertsToCsv, alertsToNft, alertsToSarif, alertsToSuricata, alertsToWireshark, labCapture, maskPayload, narrate, parseConfigFile, readCapture, remediation, trainBaseline, writeCapture, type Alert } from "../src";

const alertsOf = (id: (typeof LAB_IDS)[number]) => {
  const out: Alert[] = [];
  const s = new Sensor({ model: trainBaseline({ seed: 99, minutes: 8 }), onAlert: (a, isNew) => isNew && out.push(a) });
  for (const p of readCapture(writeCapture(labCapture(id).packets)).packets) s.ingest(p);
  s.flows.flush();
  return out;
};
const all = [...alertsOf("c2-exfil"), ...alertsOf("lateral")];

const SURICATA = /^alert (tcp|udp|dns|tls|icmp|ip|http) (\S+) (\S+) -> (\S+) (\S+) \((?:[^"]|"[^"]*")*sid:\d+; rev:\d+;\)$/;
const NFT = /^nft add rule inet filter (input|forward|output) (ip|ip6) saddr \S+( (ip|ip6) daddr \S+)?( (tcp|udp) dport \d+)? drop$|^nft add rule inet filter (input|forward|output) (ip|ip6) daddr \S+ drop$|^nft add rule inet filter forward (ip|ip6) saddr \S+ (ip|ip6) daddr \S+ (icmp|icmpv6) type echo-request drop$/;
const UFW = /^ufw deny (from \S+( to \S+( port \d+ proto (tcp|udp))?)?|out to \S+)$/;

describe("plain-language and rule integrity", () => {
  it("every alert points at real frames", () => {
    expect(all.length).toBeGreaterThan(5);
    for (const a of all) {
      expect(a.frames?.length ?? 0, a.title).toBeGreaterThanOrEqual(1);
      for (const f of a.frames!) expect(Number.isInteger(f) && f >= 1, `${a.title} frame ${f}`).toBe(true);
    }
  });

  it("the frames really show the behaviour (the first frame is in the capture)", () => {
    const lab = labCapture("lateral");
    const cap = readCapture(writeCapture(lab.packets));
    const by = new Map(cap.packets.map((p) => [p.no, p]));
    const a = alertsOf("lateral").find((x) => x.type === "cleartext_creds")!;
    const p = by.get(a.frames![0])!;
    expect(p.cred).toBeTruthy();
    expect(p.src).toBe(a.src);
  });

  it("emits well-formed Suricata, nftables, ufw and Wireshark text for every alert", () => {
    for (const a of all) {
      const r = remediation(a);
      if (r.suricata) expect(r.suricata, a.title).toMatch(SURICATA);
      if (r.nft) expect(r.nft, a.title).toMatch(NFT);
      if (r.ufw) expect(r.ufw, a.title).toMatch(UFW);
      expect(r.wireshark.length, a.title).toBeGreaterThan(3);
      expect((r.wireshark.match(/"/g) ?? []).length % 2, a.title).toBe(0);
      expect((r.wireshark.match(/\(/g) ?? []).length, a.title).toBe((r.wireshark.match(/\)/g) ?? []).length);
      expect(r.wireshark, a.title).not.toMatch(/[;`$\\]/);
    }
  });

  it("builds a rule from the alert's own addresses", () => {
    const b = all.find((a) => a.type === "beaconing")!;
    const r = remediation(b);
    expect(r.wireshark).toContain("203.0.113.50");
    expect(r.suricata).toContain("203.0.113.50");
    expect(r.nft).toContain("203.0.113.50");
    const d = all.find((a) => a.type === "dns_tunnel")!;
    expect(remediation(d).wireshark).toContain("dns.qry.name contains");
    expect(remediation(d).sinkhole).toMatch(/^address=\/[a-z0-9.-]+\/0\.0\.0\.0$/);
  });

  it("refuses to put hostile text into a command", () => {
    const evil: Alert = { id: "x", type: "dns_tunnel", severity: "high", title: 'x"; drop(); #', description: "", src: "10.0.0.5; rm -rf /", dst: 'evil.com"; reject; ', firstSeen: 0, lastSeen: 0, count: 1, mitre: { id: "T", name: "n", tactic: "t" }, evidence: {}, frames: [1] };
    const r = remediation(evil);
    for (const s of [r.wireshark, r.suricata, r.nft, r.ufw, r.sinkhole]) expect(s).not.toMatch(/rm -rf|reject;|drop\(\)/);
  });

  it("keeps the fragment filter's OR inside its parentheses", () => {
    const f = { ...all[0], type: "fragment_evasion", src: "10.0.0.5", dst: "10.0.0.9" } as Alert;
    expect(remediation(f).wireshark).toBe("ip.src == 10.0.0.5 && (ip.flags.mf == 1 || ip.frag_offset > 0)");
  });

  it("never writes a rule that cuts all DNS for a host", () => {
    for (const a of all.filter((x) => x.type === "dns_tunnel")) expect(remediation(a).nft).not.toMatch(/dport 53/);
  });

  it("tells it in three parts", () => {
    for (const a of all) {
      const n = narrate(a);
      expect(n.what.length).toBeGreaterThan(20);
      expect(n.receipts.frames.length).toBeGreaterThanOrEqual(1);
      expect(n.next.steps.length + (n.next.suricata ? 1 : 0)).toBeGreaterThan(0);
    }
  });

  it("masks every captured credential in every export", () => {
    const secrets = ["Spring2026-lab", "Winter-2026-lab", btoa("svc-backup:Spring2026-lab")];
    const texts = [alertsToCsv(all), JSON.stringify(alertsToSarif(all)), alertsToSuricata(all), alertsToNft(all), alertsToWireshark(all), JSON.stringify(all)];
    for (const t of texts) for (const s of secrets) expect(t).not.toContain(s);
    expect(all.find((a) => a.type === "cleartext_creds")!.evidence.password).toMatch(/^\*+$/);
  });

  it("makes CSV cells that a spreadsheet will not run as formulas", () => {
    const a = { ...all[0], title: "=HYPERLINK(\"http://x\")", src: "+1+1", dst: "@SUM(A1)" } as Alert;
    const rows = alertsToCsv([a]).split("\n")[1];
    expect(rows).toContain("'=HYPERLINK");
    expect(rows).toContain("'+1+1");
    expect(rows).toContain("'@SUM");
  });

  it("writes SARIF 2.1.0 with frame numbers", () => {
    const s = alertsToSarif(all);
    expect(s.version).toBe("2.1.0");
    expect(s.runs[0].results.length).toBe(all.length);
    expect(s.runs[0].results[0].locations[0].physicalLocation.region.startLine).toBeGreaterThanOrEqual(1);
  });

  it("hides Authorization, cookies and FTP passwords in raw bytes, keeping the length", () => {
    const raw = new TextEncoder().encode("GET / HTTP/1.1\r\nAuthorization: Basic c2VjcmV0OnBhc3M=\r\nCookie: sid=abc123\r\n\r\nPASS hunter2\r\n");
    const masked = maskPayload(raw);
    const text = new TextDecoder().decode(masked);
    expect(masked.length).toBe(raw.length);
    expect(text).not.toContain("c2VjcmV0");
    expect(text).not.toContain("abc123");
    expect(text).not.toContain("hunter2");
    expect(text).toContain("GET / HTTP/1.1");
  });
});

describe(".packeteye.yaml", () => {
  it("reads domains and types", () => {
    const r = parseConfigFile("suppress:\n  domains:\n    - updates.corp.example\n  types:\n    - lateral_sweep\n");
    expect(r.errors).toEqual([]);
    expect(r.suppress.domains).toEqual(["updates.corp.example"]);
    expect(r.suppress.types).toEqual(["lateral_sweep"]);
  });
  it("says what is wrong, with the line", () => {
    const r = parseConfigFile("suppress:\n  types:\n    - not_a_type\n  domains:\n    - not a domain\nfoo: bar\n");
    expect(r.errors.length).toBe(3);
    expect(r.errors[0]).toMatch(/^Line 3/);
  });
  it("leaves out the alert types it names", () => {
    const base = alertsOf("lateral").length;
    const { suppress } = parseConfigFile("suppress:\n  types:\n    - cleartext_creds\n");
    const out: Alert[] = [];
    const s = new Sensor({ config: { ...(new Sensor().engine.config), suppress }, onAlert: (a, n) => n && out.push(a) });
    for (const p of readCapture(writeCapture(labCapture("lateral").packets)).packets) s.ingest(p);
    s.flows.flush();
    expect(out.some((a) => a.type === "cleartext_creds")).toBe(false);
    expect(out.length).toBeLessThan(base);
  });
});

describe("review fixes: masking and exports", () => {
  it("hides other authorization schemes, key headers and lower-case PASS", () => {
    const t = new TextDecoder().decode(maskPayload(new TextEncoder().encode("Authorization: NTLM TlRMTVNTUAAB\r\nProxy-Authorization: Negotiate YIIabc\r\nX-Api-Key: sk-live-abcdef\r\n\r\npass hunter2\r\n")));
    for (const s of ["TlRMTVNTUAAB", "YIIabc", "sk-live-abcdef", "hunter2"]) expect(t).not.toContain(s);
  });
  it("cuts a long username, which can hold a token", () => {
    const a = all.find((x) => x.type === "cleartext_creds")!;
    expect(String(a.evidence.user).length).toBeLessThanOrEqual(20);
  });
  it("writes SARIF with a line number even when an alert has no frames", () => {
    const s = alertsToSarif([{ ...all[0], frames: [] }]);
    expect(s.runs[0].results[0].locations[0].physicalLocation.region.startLine).toBe(1);
  });
  it("shows a time from a damaged capture as an empty cell, not an error", () => {
    expect(() => alertsToCsv([{ ...all[0], firstSeen: 1.8e16 }])).not.toThrow();
  });
});
