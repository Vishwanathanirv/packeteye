import { useState } from "react";
import { narrate, type Alert } from "@packeteye/core";
import { SevBadge } from "../ui";

const copy = async (t: string) => {
  try {
    await navigator.clipboard.writeText(t);
    return true;
  } catch {
    return false;
  }
};

export function CopyBlock({ label, text, hint }: { label: string; text: string; hint?: string }) {
  const [done, setDone] = useState<boolean | null>(null);
  if (!text) return null;
  return (
    <div>
      <div className="flex items-center justify-between gap-2">
        <span className="text-[12px] font-semibold text-muted">{label}</span>
        <button
          className="chip"
          onClick={async () => {
            setDone(await copy(text));
            setTimeout(() => setDone(null), 1500);
          }}
        >
          {done === null ? "Copy" : done ? "Copied" : "Select and copy"}
        </button>
      </div>
      <pre className="mono mt-1 overflow-x-auto rounded-sm border border-line bg-surface-2 p-2.5 text-[11.5px] leading-relaxed text-ink">{text}</pre>
      {hint && <p className="mt-1 text-[11.5px] text-faint">{hint}</p>}
    </div>
  );
}

/** How often each gap between callbacks occurred. A tall bar at the marked period is the beacon. */
function Intervals({ s }: { s: Extract<NonNullable<Alert["series"]>, { kind: "intervals" }> }) {
  const max = Math.max(1, ...s.bins.map((b) => b.count));
  const W = 420;
  const H = 90;
  const lo = s.bins[0]?.fromMs ?? 0;
  const hi = s.bins[s.bins.length - 1]?.toMs ?? 1;
  const bw = W / Math.max(1, s.bins.length);
  const px = ((s.periodMs - lo) / Math.max(1, hi - lo)) * W;
  return (
    <figure>
      <svg viewBox={`0 0 ${W} ${H + 16}`} className="w-full" role="img" aria-label={`Gaps between callbacks, clustered near ${(s.periodMs / 1000).toFixed(1)} seconds`}>
        {s.bins.map((b, i) => (
          <rect key={i} x={i * bw + 1} width={Math.max(1, bw - 2)} y={H - (b.count / max) * H} height={(b.count / max) * H} fill="var(--accent)" />
        ))}
        <line x1={px} x2={px} y1={0} y2={H} stroke="var(--bad)" strokeDasharray="3 3" />
        <text x={0} y={H + 12} fontSize={10} fill="var(--faint)" fontFamily="var(--font-mono)">{`${(lo / 1000).toFixed(0)}s`}</text>
        <text x={W} y={H + 12} fontSize={10} fill="var(--faint)" textAnchor="end" fontFamily="var(--font-mono)">{`${(hi / 1000).toFixed(0)}s`}</text>
      </svg>
      <figcaption className="text-[11.5px] text-faint">Gap between callbacks. Dashed line: the period, {(s.periodMs / 1000).toFixed(1)} s.</figcaption>
    </figure>
  );
}

/** What pushed the score up, as a running total: each bar starts where the one before ended. */
function Waterfall({ s }: { s: Extract<NonNullable<Alert["series"]>, { kind: "drivers" }> }) {
  let acc = 0;
  return (
    <figure>
      <ul className="space-y-1.5" aria-label="What pushed the score up">
        {s.items.map((d) => {
          const left = acc;
          acc += d.share;
          return (
            <li key={d.label} className="grid grid-cols-[9.5rem_1fr_2.5rem] items-center gap-2 text-[12px]">
              <span className="truncate text-muted">{d.label}</span>
              <span className="relative h-2.5 rounded-sm bg-surface-2">
                <span className="absolute top-0 h-full rounded-sm bg-accent" style={{ left: `${left * 100}%`, width: `${Math.max(1.5, d.share * 100)}%` }} />
              </span>
              <span className="lcd text-right text-faint">{Math.round(d.share * 100)}%</span>
            </li>
          );
        })}
      </ul>
      <figcaption className="mt-1 text-[11.5px] text-faint">Share of the score by feature.</figcaption>
    </figure>
  );
}

export function AlertCard({ alert, onFrame, onFollow }: { alert: Alert; onFrame: (no: number) => void; onFollow: (no: number) => void }) {
  const n = narrate(alert);
  const r = n.next;
  return (
    <article className="space-y-5">
      <header>
        <SevBadge s={alert.severity} />
        <h2 className="mt-1.5 text-lg font-semibold leading-snug">{alert.title}</h2>
        <p className="lcd mt-1 text-[11.5px] text-faint">
          {alert.src} → {alert.dst} · {alert.mitre.id} {alert.mitre.name}
        </p>
      </header>
      <section>
        <h3 className="text-[12px] font-semibold uppercase tracking-wide text-faint">What happened</h3>
        <p className="mt-1 text-[0.95rem] leading-relaxed">{n.what}</p>
      </section>
      {alert.series?.kind === "intervals" && <Intervals s={alert.series} />}
      {alert.series?.kind === "drivers" && <Waterfall s={alert.series} />}
      <section>
        <h3 className="text-[12px] font-semibold uppercase tracking-wide text-faint">Packet receipts</h3>
        <div className="mt-1.5 flex flex-wrap gap-1.5">
          {n.receipts.frames.map((f) => (
            <button key={f} className="chip lcd" onClick={() => onFrame(f)} aria-label={`Show frame ${f}`}>
              #{f}
            </button>
          ))}
          {n.receipts.frames.length > 0 && (
            <button className="chip" onClick={() => onFollow(n.receipts.frames[0])}>
              Follow stream
            </button>
          )}
        </div>
        <p className="mt-1.5 text-[12px] text-faint">{n.receipts.note}</p>
      </section>
      <section className="space-y-3">
        <h3 className="text-[12px] font-semibold uppercase tracking-wide text-faint">What to do next</h3>
        {r.steps.length > 0 && (
          <ul className="list-disc space-y-1 pl-5 text-sm leading-relaxed">
            {r.steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
        )}
        <CopyBlock label="Wireshark display filter" text={r.wireshark} />
        <CopyBlock label="Suricata rule" text={r.suricata} hint="Add to a local rules file and reload Suricata." />
        <CopyBlock label="nftables" text={r.nft} hint="Blocks the traffic. Check it first." />
        <CopyBlock label="ufw" text={r.ufw} />
        <CopyBlock label="DNS sinkhole (dnsmasq)" text={r.sinkhole} />
      </section>
    </article>
  );
}
