import { useMemo } from "react";
import type { Alert } from "@packeteye/core";
import type { Summary } from "./types";

export const STAGES = ["Recon", "Initial access", "Command and control", "Exfiltration"] as const;
export type Stage = (typeof STAGES)[number] | "Credential access" | "Lateral movement";

/** Where an alert sits in the chain of an intrusion. */
export function stageOf(a: Alert): (typeof STAGES)[number] {
  switch (a.type) {
    case "port_scan":
    case "host_sweep":
    case "lateral_sweep":
    case "arp_spoof":
    case "fragment_evasion":
      return "Recon";
    case "brute_force":
    case "cleartext_creds":
    case "name_poisoning":
    case "syn_flood":
      return "Initial access";
    case "dns_tunnel":
    case "icmp_tunnel":
    case "http_covert":
      return "Exfiltration";
    default:
      return "Command and control";
  }
}

const bare = (s: string) => s.replace(/:\d+$/, "");

/** The four stages, lit for the hosts involved in the chosen alert. */
export function KillChain({ alerts, current }: { alerts: Alert[]; current: Alert | null }) {
  const host = current ? bare(current.src) : null;
  const mine = host ? alerts.filter((a) => bare(a.src) === host || bare(a.dst) === host) : [];
  const lit = new Set(mine.map(stageOf));
  const now = current ? stageOf(current) : null;
  return (
    <ol className="flex flex-wrap items-stretch gap-1.5" aria-label="Stages of an intrusion">
      {STAGES.map((s, i) => (
        <li key={s} className="flex items-center gap-1.5">
          <span className={`rounded-sm border px-2.5 py-1 text-[12px] ${now === s ? "border-accent bg-accent-soft font-semibold text-ink" : lit.has(s) ? "border-line-strong text-ink" : "border-line text-faint"}`}>{s}</span>
          {i < STAGES.length - 1 && <span className="text-faint" aria-hidden>→</span>}
        </li>
      ))}
    </ol>
  );
}

const COLS = [
  { key: "host", title: "Inside hosts", x: 150 },
  { key: "gateway", title: "Gateway and DNS", x: 480 },
  { key: "external", title: "Outside", x: 810 },
] as const;

/** Who talked to whom: inside hosts, the gateway and resolver, outside addresses. The chosen alert's path is drawn bright. */
export function Topology({ data, current }: { data: Summary; current: Alert | null }) {
  const lay = useMemo(() => {
    const involved = new Set<string>(current ? [bare(current.src), bare(current.dst)] : []);
    const alerted = new Set(data.alerts.flatMap((a) => [bare(a.src), bare(a.dst)]));
    const rank = (ip: string, bytes: number) => (involved.has(ip) ? 3e15 : alerted.has(ip) ? 2e15 : 0) + bytes;
    const cols: Record<string, { ip: string; bytes: number }[]> = { host: [], gateway: [], external: [] };
    for (const n of data.nodes) cols[n.role].push({ ip: n.ip, bytes: n.bytes });
    const cap = { host: 14, gateway: 4, external: 14 };
    const pos = new Map<string, { x: number; y: number }>();
    const more: Record<string, number> = {};
    for (const c of COLS) {
      const list = cols[c.key].sort((a, b) => rank(b.ip, b.bytes) - rank(a.ip, a.bytes));
      const take = list.slice(0, cap[c.key]);
      more[c.key] = list.length - take.length;
      take.forEach((n, i) => pos.set(n.ip, { x: c.x, y: 52 + i * (take.length > 1 ? Math.min(30, 330 / (take.length - 1)) : 0) }));
    }
    return { pos, more };
  }, [data, current]);

  const path = current ? new Set([`${bare(current.src)}>${bare(current.dst)}`, `${bare(current.dst)}>${bare(current.src)}`]) : null;
  const maxB = Math.max(1, ...data.edges.map((e) => e.bytes));
  return (
    <svg viewBox="0 0 960 420" className="w-full" role="img" aria-label="Map of hosts and who they talked to">
      {COLS.map((c) => (
        <text key={c.key} x={c.x} y={20} textAnchor="middle" fontSize={11} fill="var(--faint)">
          {c.title}
        </text>
      ))}
      {data.edges.map((e, i) => {
        const a = lay.pos.get(e.src);
        const b = lay.pos.get(e.dst);
        if (!a || !b) return null;
        const hot = path?.has(`${e.src}>${e.dst}`);
        return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={hot ? "var(--bad)" : "var(--line-strong)"} strokeWidth={hot ? 2.4 : 0.6 + (e.bytes / maxB) * 1.6} opacity={path ? (hot ? 1 : 0.18) : 0.55} />;
      })}
      {[...lay.pos.entries()].map(([ip, p]) => {
        const hot = current && (ip === bare(current.src) || ip === bare(current.dst));
        return (
          <g key={ip} opacity={path && !hot ? 0.45 : 1}>
            <circle cx={p.x} cy={p.y} r={hot ? 6 : 4} fill={hot ? "var(--bad)" : p.x < 300 ? "var(--node)" : p.x < 600 ? "var(--accent)" : "var(--node-ext)"} />
            <text x={p.x + (p.x < 300 ? -11 : 11)} y={p.y + 4} textAnchor={p.x < 300 ? "end" : "start"} fontSize={11} fill={hot ? "var(--ink)" : "var(--muted)"} fontFamily="var(--font-mono)">
              {ip}
            </text>
          </g>
        );
      })}
      {COLS.map((c) => (lay.more[c.key] > 0 ? <text key={c.key} x={c.x} y={410} textAnchor="middle" fontSize={10.5} fill="var(--faint)">{`${lay.more[c.key]} more`}</text> : null))}
    </svg>
  );
}
