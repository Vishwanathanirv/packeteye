import type { Alert } from "../types";
import { maskText } from "./mask";
import { remediation } from "./rules";

const safe = (v: unknown) => maskText(String(v));

/** A spreadsheet runs text that starts with = + - @ as a formula. Prefix it so it stays text. */
export const csvCell = (v: unknown): string => {
  let s = safe(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

/** A time that cannot be shown (from a damaged capture) becomes an empty cell instead of an error. */
export const isoSafe = (ts: number) => (Number.isFinite(ts) && Math.abs(ts) <= 8.64e15 ? new Date(ts).toISOString() : "");

export function alertsToCsv(alerts: Alert[]): string {
  const head = ["id", "type", "severity", "title", "source", "target", "first_seen", "last_seen", "count", "attack_id", "frames"];
  const rows = alerts.map((a) => [a.id, a.type, a.severity, a.title, a.src, a.dst, isoSafe(a.firstSeen), isoSafe(a.lastSeen), a.count, a.mitre.id, (a.frames ?? []).join(" ")]);
  return [head, ...rows].map((r) => r.map(csvCell).join(",")).join("\n") + "\n";
}

export function alertsToSuricata(alerts: Alert[]): string {
  const rules = alerts.map((a) => remediation(a).suricata).filter(Boolean);
  return ["# Rules written by PacketEye for the alerts in this capture. Review each one before loading it.", ...new Set(rules)].join("\n") + "\n";
}

export function alertsToNft(alerts: Alert[]): string {
  const cmds = alerts.map((a) => remediation(a).nft).filter(Boolean);
  return ["#!/bin/sh", "# Block rules for the alerts in this capture. Read every line first: each one drops traffic, and a wrong address can cut you off.", "# These assume a table named filter with input, forward and output chains. Create them first if you do not have them.", "nft add table inet filter 2>/dev/null", "nft 'add chain inet filter forward { type filter hook forward priority 0; }' 2>/dev/null", "nft 'add chain inet filter input { type filter hook input priority 0; }' 2>/dev/null", ...new Set(cmds)].join("\n") + "\n";
}

export function alertsToWireshark(alerts: Alert[]): string {
  return alerts.map((a) => `# ${maskText(a.title).replace(/[\r\n]+/g, " ")}\n${remediation(a).wireshark}`).join("\n\n") + "\n";
}

/** SARIF 2.1.0, one result per alert. Locations are frame numbers in the capture. */
export function alertsToSarif(alerts: Alert[], file = "capture.pcap") {
  const level = { low: "note", medium: "warning", high: "error", critical: "error" } as const;
  const types = [...new Set(alerts.map((a) => a.type))];
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "PacketEye", rules: types.map((t) => ({ id: `PE-${t.toUpperCase()}`, name: t, shortDescription: { text: alerts.find((a) => a.type === t)!.mitre.name } })) } },
        results: alerts.map((a) => ({
          ruleId: `PE-${a.type.toUpperCase()}`,
          level: level[a.severity],
          message: { text: safe(a.title + ": " + a.description) },
          locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: Math.max(1, a.frames?.[0] ?? 1) } } }],
          properties: { frames: a.frames ?? [], source: a.src, target: a.dst, attack: a.mitre.id },
        })),
      },
    ],
  };
}
